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

Los datos de PROCERT viven en la base del backend de ventas, así que `FIRMA_VENTAS_URL` (terminada en `/certificados`) y `FIRMA_VENTAS_API_KEY` son obligatorias. Todas las llamadas son `POST` con el header `X-API-Key`:

- `/sign/certificate` envía el certificado completo a `FIRMA_VENTAS_URL`.
- `/sign/validation` envía la decisión a `FIRMA_VENTAS_VALIDACIONES_URL` (por defecto `.../validaciones`).
- `/sign/cert` consulta `FIRMA_VENTAS_CONSULTA_URL` (por defecto `.../certificados/consulta`).

Cada entrega se escribe en `FIRMA_DATA_DIR/pendientes`, cifrada (AES-GCM, llave derivada de `FIRMA_JWT_SECRET`) y con permisos 0600. PROCERT recibe `true` en cuanto está escrita, sin esperar al backend. El envío va aparte, se reintenta cada 30 segundos y el archivo se borra cuando el backend confirma. Si el backend rechaza los datos (400 o 422) el archivo queda como `.rechazado` para revisarlo. No cambiar `FIRMA_JWT_SECRET` con pendientes en disco.

`firma-qa migrar` sube al backend los `certificados.jsonl` y `validaciones.jsonl` que dejó la versión anterior en `FIRMA_DATA_DIR`. No borra los archivos. Configurar nginx y el proceso del VPS corresponde al despliegue.

```sh
go test ./...
```
