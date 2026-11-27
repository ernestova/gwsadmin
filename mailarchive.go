package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// A mail backup can be kept in Google Drive instead of, or besides, being restored into a
// mailbox: the backup folder is packed into one zip file and uploaded to the My Drive of
// the user who should keep it. One file is used rather than one per message, which would
// take hours to upload and bury the Drive under thousands of .eml files.

// mailArchiveProp marks the uploaded file, so a later run finds it and replaces its
// content instead of piling up copies.
const mailArchiveProp = "gwsadminMailBackup"

// uploadChunk is the size of each piece of a resumable upload. Drive requires a multiple
// of 256 KiB.
var uploadChunk int64 = 32 << 20

// archiveState is what an upload leaves in drive-upload.json inside the backup folder.
type archiveState struct {
	Owner     string `json:"owner"`
	FileID    string `json:"fileId"`
	Name      string `json:"name"`
	IndexSize int64  `json:"indexSize"` // size of index.jsonl when it was uploaded
}

// zipBackup packs the backup folder into zipPath and returns the number of files packed.
// The restore logs and earlier upload state are left out: they describe this machine's
// runs, not the mailbox.
func zipBackup(dir, zipPath string) (int, error) {
	out, err := os.OpenFile(zipPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	zw := zip.NewWriter(out)
	n := 0
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if base := filepath.Base(rel); strings.HasPrefix(base, "restored-") || base == "drive-upload.json" {
			return nil
		}
		w, err := zw.Create(filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		n++
		_, err = io.Copy(w, f)
		return err
	})
	if cerr := zw.Close(); err == nil {
		err = cerr
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return n, err
}

// UploadMailBackup uploads the mail backup in `dir` to the My Drive of `owner` as one zip
// file, replacing the content of the one uploaded before. Nothing is uploaded when the
// backup has not changed since. The local backup is kept.
func (d *Drive) UploadMailBackup(ctx context.Context, owner, dir string) (*archiveState, bool, error) {
	var meta backupMeta
	data, err := os.ReadFile(filepath.Join(dir, "backup.json"))
	if err != nil {
		return nil, false, fmt.Errorf("%s does not hold a mail backup: %w", dir, err)
	}
	if err := json.Unmarshal(data, &meta); err != nil || meta.Email == "" {
		return nil, false, fmt.Errorf("%s: unreadable backup.json", dir)
	}
	var indexSize int64
	if fi, err := os.Stat(filepath.Join(dir, "index.jsonl")); err == nil {
		indexSize = fi.Size()
	}
	name := "Mail backup - " + meta.Email + ".zip"

	// The file uploaded before, if it is still there.
	tok, err := d.token(ctx, owner)
	if err != nil {
		return nil, false, err
	}
	var found struct {
		Files []struct {
			ID string `json:"id"`
		} `json:"files"`
	}
	q := url.Values{
		"q":      {fmt.Sprintf("appProperties has { key='%s' and value='%s' } and 'me' in owners and trashed = false", mailArchiveProp, strings.ReplaceAll(meta.Email, "'", `\'`))},
		"fields": {"files(id)"}, "pageSize": {"10"},
	}
	if err := d.c.JSON(ctx, "GET", d.url("/files", q), tok, nil, &found); err != nil {
		return nil, false, fmt.Errorf("look for an earlier upload: %w", err)
	}
	fileID := ""
	if len(found.Files) > 0 {
		fileID = found.Files[0].ID
	}
	statePath := filepath.Join(dir, "drive-upload.json")
	if fileID != "" {
		var st archiveState
		if data, err := os.ReadFile(statePath); err == nil && json.Unmarshal(data, &st) == nil &&
			st.FileID == fileID && st.IndexSize == indexSize && strings.EqualFold(st.Owner, owner) {
			return &st, true, nil
		}
	}

	zipPath := filepath.Join(filepath.Dir(dir), "mail-backup.zip")
	files, err := zipBackup(dir, zipPath)
	if err != nil {
		return nil, false, fmt.Errorf("pack the backup: %w", err)
	}
	defer os.Remove(zipPath)
	fi, err := os.Stat(zipPath)
	if err != nil {
		return nil, false, err
	}
	fmt.Printf("  %d files packed, %d MB to upload\n", files, fi.Size()>>20)

	body := map[string]any{
		"name":          name,
		"description":   "Mail of " + meta.Email + ", backed up by gwsadmin. One .eml file per message; index.jsonl lists them with their labels.",
		"appProperties": map[string]string{mailArchiveProp: meta.Email},
	}
	method, path := "POST", "/upload/drive/v3/files"
	if fileID != "" {
		method, path = "PATCH", "/upload/drive/v3/files/"+url.PathEscape(fileID)
	}
	id, err := d.resumableUpload(ctx, owner, method, d.c.URL(hostDrive, path, url.Values{"uploadType": {"resumable"}, "fields": {"id"}}), body, "application/zip", zipPath, fi.Size())
	if err != nil {
		return nil, false, fmt.Errorf("upload the backup: %w", err)
	}
	st := &archiveState{Owner: owner, FileID: id, Name: name, IndexSize: indexSize}
	if data, err := json.MarshalIndent(st, "", "  "); err == nil {
		_ = os.WriteFile(statePath, append(data, '\n'), 0o600)
	}
	return st, false, nil
}

// resumableUpload sends a file with Drive's resumable protocol: a first request opens a
// session, and the content follows in chunks. A chunk that fails is retried from wherever
// Google says the upload stands. It returns the ID of the file.
func (d *Drive) resumableUpload(ctx context.Context, user, method, u string, meta any, contentType, path string, size int64) (string, error) {
	payload, err := json.Marshal(meta)
	if err != nil {
		return "", err
	}
	tok, err := d.token(ctx, user)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("X-Upload-Content-Type", contentType)
	req.Header.Set("X-Upload-Content-Length", strconv.FormatInt(size, 10))
	req.Header.Set("User-Agent", "gwsadmin/"+version)
	resp, err := d.c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", parseAPIError(resp.StatusCode, data)
	}
	session := resp.Header.Get("Location")
	if session == "" {
		return "", errors.New("Google opened no upload session")
	}

	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	// put sends one request to the session and returns how many bytes Google holds, or
	// the finished file's ID.
	put := func(rng string, body io.Reader, length int64) (int64, string, error) {
		req, err := http.NewRequestWithContext(ctx, "PUT", session, body)
		if err != nil {
			return 0, "", err
		}
		req.ContentLength = length
		req.Header.Set("Content-Range", rng)
		req.Header.Set("User-Agent", "gwsadmin/"+version)
		resp, err := d.c.HTTP.Do(req)
		if err != nil {
			return 0, "", err
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		switch {
		case resp.StatusCode == 200 || resp.StatusCode == 201:
			var out struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(data, &out); err != nil || out.ID == "" {
				return 0, "", errors.New("the upload finished but Google returned no file ID")
			}
			return size, out.ID, nil
		case resp.StatusCode == 308:
			// "Range: bytes=0-N" is what Google holds; no header means nothing yet.
			r := resp.Header.Get("Range")
			if r == "" {
				return 0, "", nil
			}
			last, err := strconv.ParseInt(r[strings.LastIndex(r, "-")+1:], 10, 64)
			if err != nil {
				return 0, "", fmt.Errorf("unexpected Range header %q", r)
			}
			return last + 1, "", nil
		}
		return 0, "", parseAPIError(resp.StatusCode, data)
	}

	var sent int64
	failures := 0
	lastPct := int64(-1)
	for {
		n := uploadChunk
		if size-sent < n {
			n = size - sent
		}
		rng := fmt.Sprintf("bytes %d-%d/%d", sent, sent+n-1, size)
		if size == 0 {
			rng = "bytes */0"
		}
		got, id, err := put(rng, io.NewSectionReader(f, sent, n), n)
		if err != nil {
			if ae := (*APIError)(nil); errors.As(err, &ae) && ae.Status < 500 && ae.Status != 429 {
				return "", err
			}
			if failures++; failures > d.c.MaxRetries || ctx.Err() != nil {
				return "", err
			}
			sleep(backoff(failures))
			// Ask where the upload stands before sending anything again.
			if got, id, err = put(fmt.Sprintf("bytes */%d", size), nil, 0); err != nil {
				continue
			}
		} else {
			failures = 0
		}
		if id != "" {
			fmt.Println()
			return id, nil
		}
		sent = got
		if pct := sent * 100 / size; pct/10 != lastPct/10 {
			fmt.Printf("  %d%% uploaded", pct)
			lastPct = pct
		}
	}
}
