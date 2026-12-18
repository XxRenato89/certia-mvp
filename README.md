# CertIA (MVP)

Aplicación web y API para extraer y validar certificados institucionales (PDF, DOCX, TXT e imágenes) con OCR local (Tesseract.js) y revisión humana.

- **Producción:** https://certia-mvp-gold.vercel.app
- **Evaluación:** Sumativa 4 · IA Aplicada (INACAP)

## Ejecución local

Requisitos: Python 3.12+ y [uv](https://docs.astral.sh/uv/).

```powershell
uv sync
uv run uvicorn app:app --host 127.0.0.1 --port 8010
```

Abrir en http://127.0.0.1:8010.

Variable opcional: `AUTH_SECRET` para firma HMAC-SHA256 de tokens de sesión.

## Funcionalidades

- Autenticación con tokens Bearer (HMAC-SHA256).
- Carga y validación automática de certificados (rechaza documentos que no corresponden).
- Visor OCR del texto extraído para auditoría.
- Historial con búsqueda, filtros, detalle, eliminación y exportación a CSV.
- Corrección manual de campos y panel de métricas en tiempo real.
