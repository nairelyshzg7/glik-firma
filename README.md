# Servicio de firma QA

Servicio independiente que recibe los avisos de PROCERT. Se ejecuta detrás de nginx en el VPS.

Configurar las variables de `.env.example` en el entorno del proceso. `FIRMA_USUARIO` y `FIRMA_CLAVE` son las credenciales de PROCERT hacia Glik. `FIRMA_JWT_SECRET` es un secreto independiente de al menos 32 caracteres. `FIRMA_DATA_DIR` apunta al directorio privado de almacenamiento.

Para desarrollo local, crear un archivo `.env` y ejecutar:

```sh
set -a
. ./.env
set +a
go run .
```

Por defecto el proceso escucha en `127.0.0.1:8093`. `GET /health` comprueba disponibilidad. `POST /sign/login` recibe `usuario` y `clave`, y devuelve un JWT de una hora. Los callbacks `POST /sign/validation` y `POST /sign/certificate` requieren ese JWT. Se responde `recibido: true` después de guardar y sincronizar el archivo. Las fechas sin zona se interpretan en Caracas.

Los archivos `validaciones.jsonl` y `certificados.jsonl` se crean con permisos 0600. El certificado y su clave se guardan en el archivo de certificados. El backend de ventas todavía debe integrarse para consumir los avisos. Configurar nginx y el proceso del VPS corresponde al despliegue.

```sh
go test ./...
```
