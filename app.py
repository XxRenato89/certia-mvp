from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import os
import re
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from docx import Document
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException
from pydantic import BaseModel
from pypdf import PdfReader

app = FastAPI(title="CertIA — Revisión de Certificados Institucionales")

SESSION_SECRET = os.getenv("CERTIA_SESSION_SECRET", "certia-inacap-mvp-secret-2026").encode("utf-8")
SESSION_TTL_SECONDS = 60 * 60 * 12  # 12 horas


def crear_token_sesion(usuario: dict[str, Any]) -> str:
    payload = {
        "u": usuario,
        "exp": int(time.time()) + SESSION_TTL_SECONDS,
    }
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(SESSION_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verificar_token_sesion(token: str) -> dict[str, Any] | None:
    if not token or "." not in token:
        return None
    try:
        b64, sig = token.split(".", 1)
        expected = hmac.new(SESSION_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload.get("u")
    except Exception:
        return None


def require_session(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Sesión no iniciada o expirada. Inicia sesión nuevamente.")
    token = authorization.split(" ", 1)[1].strip()
    usuario = verificar_token_sesion(token)
    if not usuario:
        raise HTTPException(status_code=401, detail="Token de sesión inválido o expirado. Inicia sesión nuevamente.")
    return usuario

BASE_DIR = Path(__file__).resolve().parent
INDEX_FILE = BASE_DIR / "public" / "index.html"
if not INDEX_FILE.exists():
    INDEX_FILE = BASE_DIR / "index.html"

DATA_DIR = BASE_DIR / "data"
try:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    STORE_FILE = DATA_DIR / "certificados.json"
except OSError:
    STORE_FILE = Path("/tmp/certia_certificados.json")


def _cargar_store() -> dict[str, dict[str, Any]]:
    if STORE_FILE.exists():
        try:
            data = json.loads(STORE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def _guardar_store() -> None:
    try:
        STORE_FILE.write_text(json.dumps(CERTIFICADOS_STORE, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


CERTIFICADOS_STORE: dict[str, dict[str, Any]] = _cargar_store()


class LoginPayload(BaseModel):
    correo: str
    contrasena: str


class CorreccionPayload(BaseModel):
    clave_campo: str
    valor_nuevo: str | None = None
    ilegible: bool = False
    usuario: str = "M. González"


class ValidarPayload(BaseModel):
    usuario: str = "M. González"


def validar_rut_chileno(rut_raw: str) -> bool:
    limpio = re.sub(r"[^0-9kK]", "", rut_raw).upper()
    if len(limpio) < 2:
        return False
    cuerpo, dv = limpio[:-1], limpio[-1]
    if not cuerpo.isdigit():
        return False
    suma = 0
    factor = 2
    for ch in reversed(cuerpo):
        suma += int(ch) * factor
        factor = 2 if factor == 7 else factor + 1
    resto = 11 - (suma % 11)
    esperado = "0" if resto == 11 else ("K" if resto == 10 else str(resto))
    return dv == esperado


def _ocr_remoto(nombre: str, contenido: bytes) -> str:
    """Ejecuta OCR real usando OCR.space sobre imágenes o PDFs escaneados."""
    api_key = os.getenv("OCR_SPACE_API_KEY", "helloworld")
    boundary = f"----CertIABoundary{uuid.uuid4().hex}"
    ext = Path(nombre).suffix.lower().lstrip(".") or "png"
    mime = "application/pdf" if ext == "pdf" else f"image/{'jpeg' if ext == 'jpg' else ext}"

    partes: list[bytes] = []
    campos = {
        "apikey": api_key,
        "language": "spa",
        "OCREngine": "2",
        "isOverlayRequired": "false",
        "scale": "true",
    }
    for k, v in campos.items():
        partes.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode("utf-8"))

    partes.append(
        (
            f"--{boundary}\r\n"
            f"Content-Disposition: form-data; name=\"file\"; filename=\"{Path(nombre).name}\"\r\n"
            f"Content-Type: {mime}\r\n\r\n"
        ).encode("utf-8")
    )
    partes.append(contenido)
    partes.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    body = b"".join(partes)

    req = urllib.request.Request(
        "https://api.ocr.space/parse/image",
        data=body,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "User-Agent": "CertIA-MVP/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.URLError as exc:
        raise HTTPException(status_code=502, detail=f"Error conectando al motor OCR: {exc.reason}") from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Error inesperado en OCR: {exc}") from exc

    if data.get("IsErroredOnProcessing"):
        err_msg = data.get("ErrorMessage") or ["No se pudo procesar la imagen con OCR."]
        if isinstance(err_msg, list):
            err_msg = "; ".join(str(x) for x in err_msg)
        raise HTTPException(status_code=422, detail=f"Motor OCR: {err_msg}")

    resultados = data.get("ParsedResults") or []
    texto = "\n".join(r.get("ParsedText", "") for r in resultados).strip()
    if len(texto) < 15:
        raise HTTPException(
            status_code=422,
            detail="El OCR no detectó texto legible en el archivo. Intenta con una foto más nítida o un PDF digital.",
        )
    return texto


def extraer_texto_archivo(nombre: str, contenido: bytes) -> tuple[str, str]:
    ext = Path(nombre).suffix.lower()
    if ext in {".txt", ".md"}:
        return contenido.decode("utf-8", errors="replace"), "PDF digital (reglas)"
    if ext == ".pdf":
        try:
            reader = PdfReader(io.BytesIO(contenido))
            if reader.is_encrypted:
                if reader.decrypt("") == 0:
                    raise HTTPException(
                        status_code=400,
                        detail="El PDF está protegido con contraseña. Sube una versión sin clave o una foto/captura del certificado.",
                    )
            texto = "\n".join(page.extract_text() or "" for page in reader.pages).strip()
            if len(texto) < 30:
                texto_ocr = _ocr_remoto(nombre, contenido)
                return texto_ocr, "Foto/escaneo (OCR + IA)"
            return texto, "PDF digital (reglas)"
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"No se pudo leer el PDF: {exc}") from exc
    if ext == ".docx":
        try:
            doc = Document(io.BytesIO(contenido))
            partes = [p.text for p in doc.paragraphs if p.text.strip()]
            for table in doc.tables:
                for row in table.rows:
                    partes.append(" | ".join(c.text.strip() for c in row.cells if c.text.strip()))
            return "\n".join(partes), "PDF digital (reglas)"
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"No se pudo leer el DOCX: {exc}") from exc
    if ext in {".jpg", ".jpeg", ".png", ".webp"}:
        texto_ocr = _ocr_remoto(nombre, contenido)
        return texto_ocr, "Foto/escaneo (OCR + IA)"
    raise HTTPException(status_code=400, detail=f"Formato no soportado: {ext}. Usa PDF, JPG, PNG, DOCX o TXT.")


def _buscar(patron: str, texto: str, default: str = "") -> str:
    m = re.search(patron, texto, re.IGNORECASE)
    return m.group(1).strip() if m else default


def _parsear_promedio(valor: str) -> float | None:
    m = re.search(r"\b([1-7][.,]\d{1,2})\b", str(valor or ""))
    if not m:
        return None
    try:
        num = float(m.group(1).replace(",", "."))
    except ValueError:
        return None
    if 1.0 <= num <= 7.0:
        return round(num, 2)
    return None


def extraer_campos_certificado(texto: str, tipo_solicitado: str, ruta: str) -> dict[str, Any]:
    texto_norm = re.sub(r"[ \t]+", " ", texto).strip()
    lower = texto_norm.lower()

    palabras_cert = [
        "certificado",
        "alumno regular",
        "concentración de notas",
        "instituto",
        "universidad",
        "inacap",
        "programa de estudio",
        "carrera",
        "semestre",
        "matrícula",
    ]
    coincidencias_cert = sum(1 for p in palabras_cert if p in lower)

    if tipo_solicitado in {"Notas", "Alumno regular"}:
        tipo_detectado = tipo_solicitado
    elif "concentración de notas" in lower or "promedio" in lower or "asignatura" in lower:
        tipo_detectado = "Notas"
    elif coincidencias_cert >= 2:
        tipo_detectado = "Alumno regular"
    else:
        tipo_detectado = "Documento no reconocido (no es certificado)"

    nro_cert = _buscar(r"N[°º]\s*(\d{5,12})", texto_norm, "")
    nombre = _buscar(
        r"(?:certifica que|estudiante|nombre[:\s]+)\s*([A-ZÁÉÍÓÚÑ][a-záéíóúñ]+(?:\s+[A-ZÁÉÍÓÚÑ][a-záéíóúñ]+){1,4})",
        texto_norm,
        "",
    )
    rut_match = re.search(r"\b(\d{1,2}\.\d{3}\.\d{3}-[\dkK]|\d{7,8}-[\dkK])\b", texto_norm)
    rut = rut_match.group(1) if rut_match else ""
    rut_ok = validar_rut_chileno(rut) if rut else False

    institucion = _buscar(
        r"^(.*?(?:instituto|universidad|inacap|cft)[^\n]*)",
        texto_norm,
        "",
    )
    if institucion.isupper() and len(institucion) > 3:
        institucion = institucion.title()

    programa = _buscar(
        r"(?:Programa de Estudio|Carrera|Programa[:\s]+)\s*([A-ZÁÉÍÓÚÑ][^,\n.]{4,60})",
        texto_norm,
        "",
    )
    titulo = _buscar(
        r"(?:Título Profesional|Título[:\s]+)\s*([A-ZÁÉÍÓÚÑ][^,\n.]{4,60})",
        texto_norm,
        "",
    )
    jornada = _buscar(r"jornada\s+(Diurna|Vespertina|Online|Semipresencial)", texto_norm, "")
    duracion = _buscar(r"duración es de\s+(\d+\s+semestres?)", texto_norm, "")

    vigencia_raw = _buscar(
        r"Vigencia:\s*(?:durante el\s+)?([^\n.]+)",
        texto_norm,
        "",
    )
    vigencia = vigencia_raw.replace("Semestre Académico del año ", "semestre ")
    vigencia_dudosa = bool(vigencia) and (
        bool(re.search(r"2O\d{2}|[O0]\d{3}|[^\d]O\d", vigencia)) or not re.search(r"20\d{2}", vigencia)
    )

    ciudad = _buscar(
        r"\n([A-ZÁÉÍÓÚÑ][a-záéíóúñ]+(?:\s+[A-ZÁÉÍÓÚÑ][a-záéíóúñ]+)?),\s*\d{1,2}\s+de\s+[a-z]+\s+de\s+\d{4}",
        texto_norm,
        "",
    )
    fecha_emision_raw = _buscar(
        r",\s*(\d{1,2}\s+de\s+[a-záéíóú]+\s+de\s+\d{4}|\d{2}[-/]\d{2}[-/]\d{4})",
        texto_norm,
        "",
    )
    meses_es = {
        "enero": "01", "febrero": "02", "marzo": "03", "abril": "04",
        "mayo": "05", "junio": "06", "julio": "07", "agosto": "08",
        "septiembre": "09", "setiembre": "09", "octubre": "10",
        "noviembre": "11", "diciembre": "12",
    }
    fecha_emision = fecha_emision_raw
    m_fecha_es = re.match(r"^(\d{1,2})\s+de\s+([a-záéíóú]+)\s+de\s+(\d{4})$", fecha_emision_raw.lower())
    if m_fecha_es:
        dia, mes_txt, anio = m_fecha_es.groups()
        mes_num = meses_es.get(mes_txt)
        if mes_num:
            fecha_emision = f"{int(dia):02d}-{mes_num}-{anio}"

    codigo_verif = _buscar(
        r"Código de verificación:\s*([A-Z0-9-]{6,32})",
        texto_norm,
        "",
    )
    promedio_raw = _buscar(
        r"(?:Promedio(?:\s+(?:general|final|acumulado|ponderado|de notas))?|P\.?\s*G\.?)\s*[:=\-]?\s*([1-7][.,]\d{1,2})",
        texto_norm,
        "",
    )
    promedio_num = _parsear_promedio(promedio_raw)
    promedio_str = f"{promedio_num:.2f}".replace(".", ",") if promedio_num is not None else ""

    def _campo(clave: str, etiqueta: str, valor: str, conf_ok: int) -> dict[str, Any]:
        encontrado = bool(valor.strip())
        return {
            "clave": clave,
            "etiqueta": etiqueta,
            "valor": valor if encontrado else "No detectado",
            "confianza": conf_ok if encontrado else 0,
            "revisar": not encontrado,
            "motivo": "" if encontrado else "Campo no encontrado en el documento.",
        }

    campos = [
        _campo("nro_certificado", "N° certificado", nro_cert, 99),
        _campo("nombre", "Nombre", nombre, 98),
        {
            "clave": "rut",
            "etiqueta": "RUT",
            "valor": (
                f"{rut}  ({'dígito verificador OK' if rut_ok else 'revisar dígito verificador'})"
                if rut
                else "No detectado"
            ),
            "valor_puro": rut or "—",
            "confianza": (99 if rut_ok else 64) if rut else 0,
            "revisar": (not rut_ok) if rut else True,
            "motivo": (
                ""
                if (rut and rut_ok)
                else ("El dígito verificador del RUT no coincide con el cálculo módulo 11." if rut else "No se encontró un RUT válido en el documento.")
            ),
        },
        _campo("institucion", "Institución", institucion, 97),
        _campo("programa", "Programa", programa, 98),
        _campo("titulo", "Título", titulo, 96),
        _campo("jornada", "Jornada", jornada, 97),
        _campo("duracion", "Duración", duracion, 95),
        {
            "clave": "vigencia",
            "etiqueta": "Vigencia",
            "valor": vigencia if vigencia else "No detectado",
            "confianza": (62 if vigencia_dudosa else 96) if vigencia else 0,
            "revisar": vigencia_dudosa or not bool(vigencia),
            "motivo": (
                "La validación de fecha falló: el año leído contiene la letra “O” en vez de un cero (2O26). Puede ser un reflejo en la foto."
                if vigencia_dudosa
                else ("" if vigencia else "Campo no encontrado en el documento.")
            ),
        },
        _campo("ciudad", "Ciudad", ciudad, 94),
        _campo("fecha_emision", "Fecha de emisión", fecha_emision, 97),
        _campo("codigo_verificacion", "Código verificación", codigo_verif, 91),
    ]
    if tipo_detectado == "Notas" or promedio_num is not None:
        campos.append(_campo("promedio", "Promedio", promedio_str, 96))

    confianza_global = round(sum(c["confianza"] for c in campos) / len(campos))
    requieren_revision = sum(1 for c in campos if c["revisar"])

    lineas_preview = [l.strip() for l in texto_norm.splitlines() if l.strip()]
    return {
        "tipo_detectado": tipo_detectado,
        "ruta": ruta,
        "confianza_global": confianza_global,
        "campos_ok": len(campos) - requieren_revision,
        "total_campos": len(campos),
        "requieren_revision": requieren_revision,
        "promedio": promedio_num,
        "campos": campos,
        "vista_previa": lineas_preview,
        "texto_crudo": texto_norm,
    }


@app.get("/", response_class=HTMLResponse)
def home() -> str:
    return INDEX_FILE.read_text(encoding="utf-8")


FALLBACK_404_HTML = """<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <title>404 — Página no encontrada · CertIA</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet" />
  <style>
    :root { --navy: #1f3864; --navy-hover: #172b4d; --bg: #f5f6fa; --card: #ffffff; --border: #d9dee8; --text: #1a1d24; --muted: #5b6475; --badge-bg: #e6e9f2; }
    * { box-sizing: border-box; font-family: 'Inter', system-ui, -apple-system, sans-serif; }
    html, body { margin: 0; padding: 0; min-height: 100vh; background: var(--bg); color: var(--text); -webkit-font-smoothing: antialiased; }
    .page { min-height: 100vh; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 24px; }
    .brand { display: inline-flex; align-items: center; gap: 10px; margin-bottom: 24px; color: var(--navy); text-decoration: none; }
    .brand-mark { width: 36px; height: 36px; border-radius: 10px; background: linear-gradient(145deg, #1f3864 0%, #132340 100%); display: inline-flex; align-items: center; justify-content: center; color: #fff; flex-shrink: 0; }
    .brand-name { font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
    .card { width: 100%; max-width: 460px; background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 40px 36px; text-align: center; box-shadow: 0 4px 20px rgba(16, 24, 40, 0.06); }
    .code-badge { display: inline-flex; align-items: center; justify-content: center; padding: 6px 14px; border-radius: 999px; background: var(--badge-bg); color: var(--navy); font-size: 13px; font-weight: 600; letter-spacing: 0.04em; margin-bottom: 16px; }
    h1 { margin: 0 0 10px; font-size: 26px; font-weight: 700; letter-spacing: -0.015em; color: var(--text); }
    p { margin: 0 0 28px; font-size: 15px; line-height: 1.5; color: var(--muted); }
    .actions { display: flex; gap: 10px; justify-content: center; flex-wrap: wrap; }
    .btn-primary { display: inline-flex; align-items: center; justify-content: center; gap: 8px; padding: 11px 20px; border-radius: 8px; background: var(--navy); color: #fff; font-size: 14px; font-weight: 600; text-decoration: none; border: 1px solid transparent; transition: background 0.15s ease; cursor: pointer; }
    .btn-primary:hover { background: var(--navy-hover); }
    .btn-secondary { display: inline-flex; align-items: center; justify-content: center; padding: 11px 18px; border-radius: 8px; background: #fff; color: var(--text); font-size: 14px; font-weight: 500; text-decoration: none; border: 1px solid var(--border); transition: background 0.15s ease; cursor: pointer; }
    .btn-secondary:hover { background: var(--bg); }
  </style>
</head>
<body>
  <main class="page">
    <a class="brand" href="/">
      <span class="brand-mark" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
          <polyline points="14 2 14 8 20 8"/>
          <polyline points="9 15 11 17 15 13"/>
        </svg>
      </span>
      <span class="brand-name">CertIA</span>
    </a>
    <section class="card">
      <div class="code-badge">ERROR 404</div>
      <h1>Página no encontrada</h1>
      <p>La ruta que buscas no existe o fue movida. Vuelve al panel principal para seguir revisando certificados.</p>
      <div class="actions">
        <a class="btn-primary" href="/">Volver al inicio</a>
        <button class="btn-secondary" type="button" onclick="history.back()">Ir atrás</button>
      </div>
    </section>
  </main>
</body>
</html>"""


@app.exception_handler(StarletteHTTPException)
async def custom_http_exception_handler(request: Request, exc: StarletteHTTPException) -> Response:
    if exc.status_code == 404 and not request.url.path.startswith("/api/"):
        not_found_file = BASE_DIR / "public" / "404.html"
        html = not_found_file.read_text(encoding="utf-8") if not_found_file.exists() else FALLBACK_404_HTML
        return HTMLResponse(content=html, status_code=404)
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


@app.get("/api/salud")
def salud() -> dict[str, str]:
    return {"estado": "ok", "servicio": "CertIA"}


@app.post("/api/login")
def login(payload: LoginPayload) -> dict[str, Any]:
    usuario_in = payload.correo.strip().lower()
    contrasena_in = payload.contrasena.strip()
    if usuario_in != "user" or contrasena_in != "user123":
        raise HTTPException(status_code=401, detail="Usuario o contraseña incorrectos.")
    usuario = {
        "nombre": "Usuario Demo",
        "corto": "Usuario",
        "cargo": "Operador · Secretaría Académica",
        "correo": "user",
    }
    token = crear_token_sesion(usuario)
    return {
        "ok": True,
        "token": token,
        "usuario": usuario,
    }


@app.get("/api/sesion")
def obtener_sesion(usuario: dict[str, Any] = Depends(require_session)) -> dict[str, Any]:
    return {"ok": True, "usuario": usuario}


@app.post("/api/logout")
def logout() -> dict[str, bool]:
    return {"ok": True}


MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
TIPOS_DOCUMENTO_VALIDOS = {"Detectar automáticamente", "Alumno regular", "Notas"}


@app.post("/api/certificados/procesar")
async def procesar_certificado(
    tipo_documento: str = Form("Detectar automáticamente"),
    texto_manual: str = Form(""),
    archivo: UploadFile | None = File(None),
    usuario: dict[str, Any] = Depends(require_session),
) -> dict[str, Any]:
    if tipo_documento not in TIPOS_DOCUMENTO_VALIDOS:
        raise HTTPException(status_code=400, detail="Tipo de documento no válido.")

    inicio = time.perf_counter()
    ruta = "PDF digital (reglas)"

    if archivo and archivo.filename:
        contenido = await archivo.read()
        if not contenido:
            raise HTTPException(status_code=400, detail="El archivo enviado está vacío.")
        if len(contenido) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="El archivo supera el límite máximo permitido de 10 MB.")
        texto, ruta = extraer_texto_archivo(archivo.filename, contenido)
        nombre_archivo = Path(archivo.filename).name
    elif texto_manual.strip():
        texto = texto_manual.strip()
        if len(texto) < 20:
            raise HTTPException(status_code=400, detail="El texto ingresado es demasiado corto (mínimo 20 caracteres).")
        nombre_archivo = "Texto ingresado"
    else:
        raise HTTPException(status_code=400, detail="Debes adjuntar un archivo (PDF, imagen, DOCX o TXT) o pegar el texto del certificado.")

    extraccion = extraer_campos_certificado(texto, tipo_documento, ruta)
    elapsed_s = max(1, round(time.perf_counter() - inicio))

    cert_id = f"cert-{uuid.uuid4().hex[:6]}"
    rut_campo = next((c for c in extraccion["campos"] if c["clave"] == "rut"), None)
    nombre_campo = next((c for c in extraccion["campos"] if c["clave"] == "nombre"), None)

    registro = {
        "id": cert_id,
        "archivo": nombre_archivo,
        "tipo": extraccion["tipo_detectado"],
        "origen": "foto" if "OCR" in ruta else "pdf",
        "tiempo_proceso_s": elapsed_s,
        "creado_ts": time.time(),
        "fecha": datetime.now().strftime("%d-%m %H:%M"),
        "estudiante": nombre_campo["valor"] if nombre_campo else "Estudiante",
        "rut": rut_campo.get("valor_puro", "—") if rut_campo else "—",
        "estado": "Pendiente",
        "revision": "—",
        "revision_seg": None,
        "valido": "—",
        "ruta": ruta,
        **extraccion,
    }
    CERTIFICADOS_STORE[cert_id] = registro
    _guardar_store()
    return registro


@app.get("/api/historial")
def obtener_historial(
    q: str = "",
    tipo: str = "todos",
    estado: str = "todos",
    usuario: dict[str, Any] = Depends(require_session),
) -> dict[str, Any]:
    items = sorted(CERTIFICADOS_STORE.values(), key=lambda x: x.get("creado_ts", 0), reverse=True)
    q_low = q.strip().lower()
    filtrados = []
    for item in items:
        if q_low and q_low not in item["estudiante"].lower() and q_low not in item["rut"].lower():
            continue
        if tipo != "todos" and item["tipo"].lower() != tipo.lower():
            continue
        if estado != "todos" and item["estado"].lower() != estado.lower():
            continue
        filtrados.append({
            "id": item["id"],
            "fecha": item["fecha"],
            "estudiante": item["estudiante"],
            "rut": item["rut"],
            "tipo": item["tipo"],
            "estado": item["estado"],
            "revision": item["revision"],
            "valido": item["valido"],
        })
    return {"total": len(filtrados), "items": filtrados}


@app.get("/api/certificados/{cert_id}")
def obtener_certificado(
    cert_id: str,
    usuario: dict[str, Any] = Depends(require_session),
) -> dict[str, Any]:
    cert = CERTIFICADOS_STORE.get(cert_id)
    if not cert:
        raise HTTPException(status_code=404, detail="Certificado no encontrado en la sesión actual.")
    return cert


@app.delete("/api/certificados/{cert_id}")
def eliminar_certificado(
    cert_id: str,
    usuario: dict[str, Any] = Depends(require_session),
) -> dict[str, bool]:
    eliminado = CERTIFICADOS_STORE.pop(cert_id, None)
    if not eliminado:
        raise HTTPException(status_code=404, detail="Certificado no encontrado.")
    _guardar_store()
    return {"ok": True}


@app.get("/api/historial/exportar")
def exportar_historial(
    q: str = "",
    tipo: str = "todos",
    estado: str = "todos",
    usuario: dict[str, Any] = Depends(require_session),
) -> Response:
    items = sorted(CERTIFICADOS_STORE.values(), key=lambda x: x.get("creado_ts", 0), reverse=True)
    q_low = q.strip().lower()
    filtrados = []
    for item in items:
        if q_low and q_low not in item["estudiante"].lower() and q_low not in item["rut"].lower():
            continue
        if tipo != "todos" and item["tipo"].lower() != tipo.lower():
            continue
        if estado != "todos" and item["estado"].lower() != estado.lower():
            continue
        filtrados.append(item)

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["Fecha", "Estudiante", "RUT", "Tipo", "Estado", "Revision", "Valido"])
    for item in filtrados:
        writer.writerow([
            item["fecha"],
            item["estudiante"],
            item["rut"],
            item["tipo"],
            item["estado"],
            item["revision"],
            item["valido"],
        ])

    return Response(
        content=buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="historial_certia.csv"'},
    )


@app.post("/api/certificados/{cert_id}/corregir")
def corregir_campo(
    cert_id: str,
    payload: CorreccionPayload,
    usuario: dict[str, Any] = Depends(require_session),
) -> dict[str, Any]:
    cert = CERTIFICADOS_STORE.get(cert_id)
    if not cert:
        raise HTTPException(status_code=404, detail="Certificado no encontrado en la sesión actual.")

    if payload.ilegible:
        cert["estado"] = "Ilegible"
        cert["valido"] = usuario.get("corto") or payload.usuario
        cert["revision"] = "—"
        _guardar_store()
        return cert

    valor_nuevo = (payload.valor_nuevo or "").strip()
    if not valor_nuevo:
        raise HTTPException(status_code=400, detail="Ingresa el valor corregido.")

    campo_obj = next((c for c in cert["campos"] if c["clave"] == payload.clave_campo), None)
    if not campo_obj:
        raise HTTPException(status_code=400, detail=f"Campo '{payload.clave_campo}' no existe en el certificado.")

    if payload.clave_campo == "rut":
        rut_limpio = valor_nuevo.split()[0]
        if not validar_rut_chileno(rut_limpio):
            raise HTTPException(status_code=400, detail="El RUT ingresado no es válido (revisa el dígito verificador).")
        valor_nuevo = rut_limpio
    elif payload.clave_campo == "nro_certificado" and not re.search(r"\d{3,}", valor_nuevo):
        raise HTTPException(status_code=400, detail="El número de certificado debe contener al menos 3 dígitos.")
    elif payload.clave_campo == "fecha_emision":
        if not re.match(r"^(\d{2}[-/]\d{2}[-/]\d{4}|\d{1,2}\s+de\s+[a-záéíóú]+\s+de\s+\d{4})$", valor_nuevo.lower()):
            raise HTTPException(status_code=400, detail="Formato de fecha inválido. Usa DD-MM-AAAA o '18 de noviembre de 2026'.")
    elif payload.clave_campo == "promedio":
        prom_num = _parsear_promedio(valor_nuevo)
        if prom_num is None:
            raise HTTPException(status_code=400, detail="El promedio debe ser una nota válida entre 1,0 y 7,0.")
        valor_nuevo = f"{prom_num:.2f}".replace(".", ",")
        cert["promedio"] = prom_num

    campo_obj["valor"] = valor_nuevo
    campo_obj["confianza"] = 100
    campo_obj["revisar"] = False
    campo_obj["motivo"] = ""
    campo_obj["corregido"] = True
    if campo_obj["clave"] == "rut":
        campo_obj["valor_puro"] = valor_nuevo
        cert["rut"] = valor_nuevo
    elif campo_obj["clave"] == "nombre":
        cert["estudiante"] = valor_nuevo

    cert["requieren_revision"] = sum(1 for c in cert["campos"] if c["revisar"])
    cert["campos_ok"] = len(cert["campos"]) - cert["requieren_revision"]
    cert["confianza_global"] = round(sum(c["confianza"] for c in cert["campos"]) / len(cert["campos"]))
    cert["tuvo_correccion"] = True
    _guardar_store()
    return cert


@app.post("/api/certificados/{cert_id}/validar")
def validar_certificado(
    cert_id: str,
    payload: ValidarPayload,
    usuario: dict[str, Any] = Depends(require_session),
) -> dict[str, Any]:
    cert = CERTIFICADOS_STORE.get(cert_id)
    if not cert:
        raise HTTPException(status_code=404, detail="Certificado no encontrado en la sesión actual.")
    if cert.get("estado") == "Ilegible":
        raise HTTPException(status_code=400, detail="Un certificado marcado como Ilegible no puede validarse.")
    pendientes = [c["etiqueta"] for c in cert.get("campos", []) if c.get("revisar")]
    if pendientes:
        raise HTTPException(
            status_code=400,
            detail=f"Aún hay {len(pendientes)} campo(s) por revisar antes de validar: {', '.join(pendientes[:4])}.",
        )

    seg = max(1, round(time.time() - cert["creado_ts"]))
    mins, secs = divmod(seg, 60)
    cert["estado"] = "Corregido" if cert.get("tuvo_correccion") else "Validado"
    cert["revision"] = f"{mins}:{secs:02d}"
    cert["revision_seg"] = seg
    cert["valido"] = usuario.get("corto") or payload.usuario
    cert["imagen_eliminada"] = True
    _guardar_store()
    return cert


@app.get("/api/metricas")
def obtener_metricas(usuario: dict[str, Any] = Depends(require_session)) -> dict[str, Any]:
    certs = list(CERTIFICADOS_STORE.values())
    total = len(certs)
    notas_count = sum(1 for c in certs if c.get("tipo") == "Notas")
    ar_count = sum(1 for c in certs if c.get("tipo") == "Alumno regular")

    tiempos = [c["revision_seg"] for c in certs if isinstance(c.get("revision_seg"), (int, float))]
    if tiempos:
        prom_seg = round(sum(tiempos) / len(tiempos))
        p_min, p_sec = divmod(prom_seg, 60)
        tiempo_promedio = f"{p_min}:{p_sec:02d} min"
    else:
        tiempo_promedio = "—"

    con_error = sum(1 for c in certs if c.get("estado") == "Ilegible" or c.get("requieren_revision", 0) > 0)
    docs_error_pct = f"{round((con_error / total) * 100)} %" if total else "0 %"

    total_campos = sum(len(c.get("campos", [])) for c in certs)
    corregidos_campos = sum(1 for c in certs for f in c.get("campos", []) if f.get("corregido"))
    aprobados_sin_correccion = total_campos - corregidos_campos
    campos_corregidos_pct = f"{(corregidos_campos / total_campos) * 100:.1f} %".replace(".", ",") if total_campos else "0 %"
    precision_ia_pct = f"{(aprobados_sin_correccion / total_campos) * 100:.1f} %".replace(".", ",") if total_campos else "—"

    def _prom_tipo(nombre_tipo: str) -> str:
        t_tipo = [c["revision_seg"] for c in certs if c.get("tipo") == nombre_tipo and isinstance(c.get("revision_seg"), (int, float))]
        if not t_tipo:
            return "—"
        pm, ps = divmod(round(sum(t_tipo) / len(t_tipo)), 60)
        return f"{pm}:{ps:02d} min"

    def _obtener_valor_campo(cert: dict[str, Any], clave: str) -> str:
        campo = next((f for f in cert.get("campos", []) if f.get("clave") == clave), None)
        val = str(campo.get("valor", "")).strip() if campo else ""
        return "" if val in {"", "No detectado", "—"} else val

    pdf_count = sum(1 for c in certs if "PDF" in c.get("ruta", ""))
    ocr_count = sum(1 for c in certs if "OCR" in c.get("ruta", ""))
    ilegible_count = sum(1 for c in certs if c.get("estado") == "Ilegible")
    validado_count = sum(1 for c in certs if c.get("estado") == "Validado")
    corregido_count = sum(1 for c in certs if c.get("estado") == "Corregido")
    pendiente_count = sum(1 for c in certs if c.get("estado") == "Pendiente")
    aprobados_count = validado_count + corregido_count
    tasa_aprobacion_pct = f"{round((aprobados_count / total) * 100)} %" if total else "—"

    # Top de promedios y distribución (solo certificados con promedio numérico válido)
    registros_con_promedio: list[dict[str, Any]] = []
    for c in certs:
        prom = c.get("promedio")
        if not isinstance(prom, (int, float)):
            prom = _parsear_promedio(_obtener_valor_campo(c, "promedio"))
        if isinstance(prom, (int, float)) and 1.0 <= prom <= 7.0:
            carrera = _obtener_valor_campo(c, "programa") or "Sin carrera detectada"
            registros_con_promedio.append({
                "estudiante": c.get("estudiante") or "Estudiante",
                "rut": c.get("rut") or "—",
                "programa": carrera,
                "promedio_num": round(float(prom), 2),
                "promedio": f"{float(prom):.2f}".replace(".", ","),
                "fecha": c.get("fecha") or "—",
                "tipo": c.get("tipo") or "Notas",
            })

    registros_con_promedio.sort(key=lambda x: x["promedio_num"], reverse=True)
    top_promedios = registros_con_promedio[:10]
    total_con_promedio = len(registros_con_promedio)
    promedio_general = (
        f"{sum(r['promedio_num'] for r in registros_con_promedio) / total_con_promedio:.2f}".replace(".", ",")
        if total_con_promedio
        else "—"
    )

    por_carrera_map: dict[str, list[float]] = {}
    for r in registros_con_promedio:
        por_carrera_map.setdefault(r["programa"], []).append(r["promedio_num"])
    promedios_por_carrera = sorted(
        [
            {
                "carrera": carrera,
                "promedio_num": round(sum(vals) / len(vals), 2),
                "promedio": f"{sum(vals) / len(vals):.2f}".replace(".", ","),
                "cantidad": len(vals),
            }
            for carrera, vals in por_carrera_map.items()
        ],
        key=lambda x: x["promedio_num"],
        reverse=True,
    )

    rangos = [
        ("6,0 – 7,0", lambda p: p >= 6.0),
        ("5,0 – 5,9", lambda p: 5.0 <= p < 6.0),
        ("4,0 – 4,9", lambda p: 4.0 <= p < 5.0),
        ("< 4,0", lambda p: p < 4.0),
    ]
    distribucion_notas = []
    for etiqueta, cond in rangos:
        cnt = sum(1 for r in registros_con_promedio if cond(r["promedio_num"]))
        pct = round((cnt / total_con_promedio) * 100) if total_con_promedio else 0
        distribucion_notas.append({"rango": etiqueta, "cantidad": cnt, "porcentaje": pct})

    tiempo_meta_ok = bool(tiempos) and (sum(tiempos) / len(tiempos)) <= 60
    error_meta_ok = total > 0 and ((con_error / total) * 100) < 10

    return {
        "semana": "Métricas en tiempo real · registros procesados",
        "kpis": {
            "tiempo_promedio": tiempo_promedio,
            "linea_base_tiempo": "Sin datos" if not tiempos else f"{len(tiempos)} revisados",
            "meta_tiempo": "≤ 1:00",
            "tiempo_meta_ok": tiempo_meta_ok,
            "docs_error": docs_error_pct,
            "linea_base_error": f"{con_error} de {total}" if total else "0 de 0",
            "meta_error": "< 10 %",
            "error_meta_ok": error_meta_ok,
            "procesados": total,
            "notas": notas_count,
            "alumno_regular": ar_count,
            "campos_corregidos_pct": campos_corregidos_pct,
            "campos_corregidos_detalle": f"{corregidos_campos} de {total_campos} campos corregidos",
            "precision_ia_pct": precision_ia_pct,
            "precision_ia_detalle": f"{aprobados_sin_correccion} de {total_campos} campos sin corrección" if total_campos else "Sin campos evaluados",
            "tasa_aprobacion_pct": tasa_aprobacion_pct,
            "tasa_aprobacion_detalle": f"{aprobados_count} aprobados · {ilegible_count} ilegibles" if total else "Sin documentos",
        },
        "serie_semanal": [
            {"etiqueta": f"#{i+1}", "tiempo": c.get("revision", "—"), "minutos": round((c.get("revision_seg") or 0) / 60, 2)}
            for i, c in enumerate(certs[-5:])
        ],
        "por_tipo": [
            {"tipo": "Notas", "actual": _prom_tipo("Notas"), "base": f"{notas_count} docs"},
            {"tipo": "Alumno regular", "actual": _prom_tipo("Alumno regular"), "base": f"{ar_count} docs"},
        ],
        "rutas": [
            {"nombre": "PDF digital (reglas)", "porcentaje": f"{round((pdf_count / total) * 100) if total else 0} %"},
            {"nombre": "Foto/escaneo (OCR + IA)", "porcentaje": f"{round((ocr_count / total) * 100) if total else 0} %"},
            {"nombre": "Marcados ilegibles", "porcentaje": f"{round((ilegible_count / total) * 100) if total else 0} %"},
        ],
        "distribucion_estados": [
            {"estado": "Validados", "cantidad": validado_count, "porcentaje": round((validado_count / total) * 100) if total else 0},
            {"estado": "Corregidos", "cantidad": corregido_count, "porcentaje": round((corregido_count / total) * 100) if total else 0},
            {"estado": "Pendientes", "cantidad": pendiente_count, "porcentaje": round((pendiente_count / total) * 100) if total else 0},
            {"estado": "Ilegibles", "cantidad": ilegible_count, "porcentaje": round((ilegible_count / total) * 100) if total else 0},
        ],
        "academico": {
            "total_con_promedio": total_con_promedio,
            "promedio_general": promedio_general,
            "top_promedios": top_promedios,
            "promedios_por_carrera": promedios_por_carrera,
            "distribucion_notas": distribucion_notas,
        },
    }
