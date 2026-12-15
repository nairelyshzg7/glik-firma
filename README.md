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

Por defecto el proceso escucha en `127.0.0.1:8093`. `GET /health` comprueba disponibilidad. `POST /sign/login` recibe `usuario` y `clave`, y devuelve un JWT de una hora. Los callbacks `POST /sign/validation` y `POST /sign/certificate` requieren ese JWT. Según la guía de PROCERT, se responde `true` (o `false` si no se pudo registrar) después de guardar y sincronizar el archivo. Las fechas sin zona se interpretan en Caracas.

`POST /sign/cert` (mismo JWT) es la consulta de PROCERT para firmar: recibe `{"idUsuario": "<cédula>"}` y devuelve `respuestaConsulta` (`200` o `404`), `rifEmpresa` (`FIRMA_RIF_EMPRESA`), `cedulaUsuario`, `certificadoGenerado`, `claveCertificado` y `serialCertificado` del último certificado recibido en `/sign/certificate` para esa cédula.

Los archivos `validaciones.jsonl` y `certificados.jsonl` se crean con permisos 0600. El certificado y su clave se guardan en el archivo de certificados. Configurar nginx y el proceso del VPS corresponde al despliegue.

Después de guardar un certificado, si `FIRMA_VENTAS_URL` está definido, el proceso hace `POST` a esa URL con `cedula`, `fecha_expiracion` y `verified: true`, y el header `X-API-Key`. La clave del certificado no sale en ese aviso. Si el backend no responde, el aviso queda en `pendientes-ventas.jsonl` y se reintenta. Hacia PROCERT, `true` sigue indicando que el archivo quedó guardado.

```sh
go test ./...
```
