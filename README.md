# CertIA — Revisión Automática de Certificados Institucionales (MVP)

Aplicación web y API REST para la validación automática de certificados institucionales (PDF, DOCX, TXT e imágenes JPG/PNG/WEBP) mediante extracción OCR en la nube (OCR.space) y verificación de campos clave con revisión humana (*Human-in-the-Loop*).

- **Producción:** https://mvp-one-eta.vercel.app
- **Evaluación:** Sumativa 4 · IA Aplicada (INACAP)

## Requisitos

- Python 3.12+
- [uv](https://docs.astral.sh/uv/) (gestor de paquetes recomendado) o `pip`

## Instalación y ejecución local

1. Clonar o ubicarse en la carpeta del proyecto:
   ```powershell
   cd mvp
   ```

2. Instalar dependencias con `uv`:
   ```powershell
   uv sync
   ```
   *(Alternativa con pip: `pip install -r requirements.txt`)*

3. (Opcional) Configurar variables de entorno si se desea usar clave propia:
   - `OCR_SPACE_API_KEY`: clave de OCR.space (incluye clave de respaldo para pruebas).
   - `AUTH_SECRET`: secreto para firma HMAC-SHA256 de tokens de sesión.

4. Iniciar el servidor local:
   ```powershell
   uv run uvicorn app:app --host 127.0.0.1 --port 8010
   ```

5. Abrir en el navegador:
   - http://127.0.0.1:8010

## Funcionalidades principales

- **Autenticación:** Inicio de sesión con tokens `Authorization: Bearer` firmados con HMAC-SHA256.
- **Carga y análisis:** Soporte para PDF, DOCX, TXT e imágenes; rechazo automático de documentos que no corresponden a certificados.
- **Visor OCR:** Despliegue del texto crudo extraído para auditoría del revisor.
- **Historial y exportación:** Búsqueda, filtros, vista de detalle, eliminación y exportación a CSV.
- **Corrección humana y métricas:** Edición manual de campos detectados y panel de métricas en tiempo real.
