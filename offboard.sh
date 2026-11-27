
#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

SOURCE="${1:?Falta correo de origen}"
TARGET="${2:?Falta correo de destino}"
MODE="${3:---plan}"

if [[ "$SOURCE" == "$TARGET" ||
      "${SOURCE##*@}" != "${TARGET##*@}" ]]; then
  echo "ERROR: las cuentas deben ser distintas y del mismo dominio."
  exit 1
fi

if [[ "$MODE" != "--plan" &&
      "$MODE" != "--execute" &&
      "$MODE" != "--delta" ]]; then
  echo "Modo invalido: $MODE"
  exit 1
fi

command -v gam >/dev/null || { echo "Falta GAM7"; exit 1; }
command -v gyb >/dev/null || { echo "Falta GYB"; exit 1; }

NAME="${SOURCE%%@*}"
BASE="$HOME/workspace-offboarding/${SOURCE}__${TARGET}"
BACKUP="$BASE/gmail"
REPORT="$BASE/reports"

mkdir -p "$BACKUP" "$REPORT"

echo "Origen: $SOURCE"
echo "Destino: $TARGET"
echo "Modo: $MODE"

# 1. Validar usuarios y autorizacion
gam info user "$SOURCE" >/dev/null
gam info user "$TARGET" >/dev/null

gyb --email "$SOURCE" --service-account \
  --action check-service-account

gyb --email "$TARGET" --service-account \
  --action check-service-account

# 2. Inventario de permisos y calendarios
gam redirect csv "$REPORT/shared-drives.csv" \
  user "$SOURCE" print shareddriveacls \
  pm emailaddress "$SOURCE" em oneitemperrow

gam user "$SOURCE" print calendars \
  noprimary > "$REPORT/calendars.csv"

gam user "$SOURCE" print events primary after now \
  > "$REPORT/future-events.csv"

if [[ "$MODE" == "--plan" ]]; then
  gam user "$SOURCE" transfer drive "$TARGET" \
    preview > "$REPORT/drive-preview.csv"

  echo "Plan generado en: $REPORT"
  exit 0
fi

# 3. Backup de Gmail, incluido correo nuevo
gyb --email "$SOURCE" --service-account \
  --action backup --local-folder "$BACKUP"

# 4. Restaurar con etiquetas agrupadas
gyb --email "$TARGET" --service-account \
  --action restore --local-folder "$BACKUP" \
  --label-prefix "Historico/$NAME"

if [[ "$MODE" == "--delta" ]]; then
  echo "Sincronizacion incremental de Gmail completada."
  exit 0
fi

# 5. Replicar permisos de Shared Drives
if [[ $(wc -l < "$REPORT/shared-drives.csv") -gt 1 ]]; then
  gam csv "$REPORT/shared-drives.csv" \
    gam create drivefileacl "~id" \
    user "$TARGET" role "~permission.role"
fi

# 6. Transferir calendarios secundarios
gam user "$SOURCE" transfer calendars "$TARGET" \
  addtonewowner

# 7. Transferir archivos de My Drive
gam user "$SOURCE" transfer drive "$TARGET" \
  targetuserfoldername "Offboarding - $SOURCE"

echo "Migracion inicial ejecutada."
echo "Reportes: $REPORT"
echo "IMPORTANTE: revisar errores, Gmail y eventos."
echo "La cuenta original NO se ha eliminado."

