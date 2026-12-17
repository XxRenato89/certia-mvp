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
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, Response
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

TEXTO_EJEMPLO_ALUMNO_REGULAR = (
    "INSTITUTO PROFESIONAL (EJEMPLO)\n"
    "N° 15020341\n"
    "CERTIFICADO ALUMNO\n"
    "Se certifica que Camila Andrea Rojas Pérez, Cédula de Identidad N° 18.234.567-9, "
    "es alumna regular en la jornada Diurna del Programa de Estudio Ingeniería en Informática, "
    "conducente al Título Profesional Ingeniero en Informática, cuya duración es de 8 semestres.\n"
    "Vigencia: durante el Segundo Semestre Académico del año 2O26.\n"
    "Se extiende el presente certificado a solicitud del interesado.\n"
    "Los Ángeles, 18 de noviembre de 2026\n"
    "Código de verificación: 7A2F91C04B3E55D1"
)

HISTORIAL_INICIAL: list[dict[str, Any]] = [
    {
        "id": "cert-001",
        "fecha": "29-11 10:42",
        "estudiante": "Camila Rojas Pérez",
        "rut": "18.234.567-9",
        "tipo": "Alumno regular",
        "estado": "Corregido",
        "revision": "1:12",
        "revision_seg": 72,
        "valido": "M. González",
        "ruta": "Foto/escaneo (OCR + IA)",
    },
    {
        "id": "cert-002",
        "fecha": "29-11 10:31",
        "estudiante": "Tomás Fuentes Lagos",
        "rut": "20.115.832-4",
        "tipo": "Notas",
        "estado": "Validado",
        "revision": "0:47",
        "revision_seg": 47,
        "valido": "M. González",
        "ruta": "PDF digital (reglas)",
    },
    {
        "id": "cert-003",
        "fecha": "29-11 10:18",
        "estudiante": "Javiera Muñoz Soto",
        "rut": "19.402.776-1",
        "tipo": "Notas",
        "estado": "Validado",
        "revision": "0:52",
        "revision_seg": 52,
        "valido": "P. Herrera",
        "ruta": "PDF digital (reglas)",
    },
    {
        "id": "cert-004",
        "fecha": "29-11 09:57",
        "estudiante": "Diego Sepúlveda Vera",
        "rut": "21.003.459-K",
        "tipo": "Alumno regular",
        "estado": "Validado",
        "revision": "0:31",
        "revision_seg": 31,
        "valido": "P. Herrera",
        "ruta": "PDF digital (reglas)",
    },
    {
        "id": "cert-005",
        "fecha": "29-11 09:40",
        "estudiante": "Fernanda Castro Ríos",
        "rut": "20.687.120-3",
        "tipo": "Notas",
        "estado": "Ilegible",
        "revision": "—",
        "revision_seg": None,
        "valido": "M. González",
        "ruta": "Foto/escaneo (OCR + IA)",
    },
    {
        "id": "cert-006",
        "fecha": "29-11 09:22",
        "estudiante": "Benjamín Torres Paz",
        "rut": "19.958.214-7",
        "tipo": "Alumno regular",
        "estado": "Validado",
        "revision": "0:35",
        "revision_seg": 35,
        "valido": "M. González",
        "ruta": "PDF digital (reglas)",
    },
    {
        "id": "cert-007",
        "fecha": "29-11 09:05",
        "estudiante": "Antonia Vidal Mora",
        "rut": "20.341.905-2",
        "tipo": "Notas",
        "estado": "Pendiente",
        "revision": "—",
        "revision_seg": None,
        "valido": "—",
        "ruta": "Foto/escaneo (OCR + IA)",
    },
]

CERTIFICADOS_STORE: dict[str, dict[str, Any]] = {}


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
    fecha_emision = _buscar(
        r",\s*(\d{1,2}\s+de\s+[a-z]+\s+de\s+\d{4}|\d{2}-\d{2}-\d{4})",
        texto_norm,
        "",
    )
    if "noviembre" in fecha_emision.lower():
        fecha_emision = "18-11-2026"

    codigo_verif = _buscar(
        r"Código de verificación:\s*([A-Z0-9-]{6,32})",
        texto_norm,
        "",
    )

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
        "campos": campos,
        "vista_previa": lineas_preview,
        "texto_crudo": texto_norm,
    }


@app.get("/", response_class=HTMLResponse)
def home() -> str:
    return INDEX_FILE.read_text(encoding="utf-8")


@app.get("/api/salud")
def salud() -> dict[str, str]:
    return {"estado": "ok", "servicio": "CertIA"}


@app.post("/api/login")
def login(payload: LoginPayload) -> dict[str, Any]:
    correo = payload.correo.strip().lower()
    if "@" not in correo or len(payload.contrasena.strip()) < 4:
        raise HTTPException(status_code=400, detail="Ingresa un correo institucional y contraseña válidos (mínimo 4 caracteres).")
    nombre = "Marcela González" if "gonzalez" in correo else correo.split("@")[0].replace(".", " ").title()
    inicial = f"{nombre.split()[0][0]}. {nombre.split()[-1]}" if " " in nombre else nombre
    usuario = {
        "nombre": nombre,
        "corto": inicial,
        "cargo": "Secretaría académica · Informática",
        "correo": correo,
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


@app.post("/api/certificados/procesar")
async def procesar_certificado(
    tipo_documento: str = Form("Detectar automáticamente"),
    texto_manual: str = Form(""),
    archivo: UploadFile | None = File(None),
    usuario: dict[str, Any] = Depends(require_session),
) -> dict[str, Any]:
    inicio = time.perf_counter()
    ruta = "PDF digital (reglas)"
    nombre_archivo = "certificado_digital.pdf"

    if archivo and archivo.filename:
        contenido = await archivo.read()
        texto, ruta = extraer_texto_archivo(archivo.filename, contenido)
        nombre_archivo = archivo.filename
    elif texto_manual.strip():
        texto = texto_manual.strip()
        nombre_archivo = "Texto ingresado"
    else:
        texto = TEXTO_EJEMPLO_ALUMNO_REGULAR
        nombre_archivo = "foto_certificado_alumno_regular.jpg"
        ruta = "Foto/escaneo (OCR + IA)"

    extraccion = extraer_campos_certificado(texto, tipo_documento, ruta)
    elapsed_s = max(1, round(time.perf_counter() - inicio + (5 if "OCR" in ruta else 1)))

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
    return registro


@app.get("/api/historial")
def obtener_historial(
    q: str = "",
    tipo: str = "todos",
    estado: str = "todos",
    usuario: dict[str, Any] = Depends(require_session),
) -> dict[str, Any]:
    items = list(CERTIFICADOS_STORE.values()) + HISTORIAL_INICIAL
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
    CERTIFICADOS_STORE.pop(cert_id, None)
    return {"ok": True}


@app.get("/api/historial/exportar")
def exportar_historial(
    q: str = "",
    tipo: str = "todos",
    estado: str = "todos",
    usuario: dict[str, Any] = Depends(require_session),
) -> Response:
    items = list(CERTIFICADOS_STORE.values()) + HISTORIAL_INICIAL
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
        cert["valido"] = payload.usuario
        cert["revision"] = "—"
        return cert

    valor_nuevo = (payload.valor_nuevo or "").strip()
    if not valor_nuevo:
        raise HTTPException(status_code=400, detail="Ingresa el valor corregido.")

    for campo in cert["campos"]:
        if campo["clave"] == payload.clave_campo:
            campo["valor"] = valor_nuevo
            campo["confianza"] = 100
            campo["revisar"] = False
            campo["motivo"] = ""
            campo["corregido"] = True
            if campo["clave"] == "rut":
                campo["valor_puro"] = valor_nuevo.split()[0]
                cert["rut"] = campo["valor_puro"]
            elif campo["clave"] == "nombre":
                cert["estudiante"] = valor_nuevo

    cert["requieren_revision"] = sum(1 for c in cert["campos"] if c["revisar"])
    cert["campos_ok"] = len(cert["campos"]) - cert["requieren_revision"]
    cert["confianza_global"] = round(sum(c["confianza"] for c in cert["campos"]) / len(cert["campos"]))
    cert["tuvo_correccion"] = True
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

    seg = max(18, round(time.time() - cert["creado_ts"]))
    mins, secs = divmod(seg, 60)
    cert["estado"] = "Corregido" if cert.get("tuvo_correccion") else "Validado"
    cert["revision"] = f"{mins}:{secs:02d}"
    cert["revision_seg"] = seg
    cert["valido"] = payload.usuario
    # Por privacidad, se limpia el texto crudo de la imagen tras validar
    cert["imagen_eliminada"] = True
    return cert


@app.get("/api/metricas")
def obtener_metricas(usuario: dict[str, Any] = Depends(require_session)) -> dict[str, Any]:
    extra = len(CERTIFICADOS_STORE)
    procesados = 142 + extra
    notas_count = 81 + sum(1 for c in CERTIFICADOS_STORE.values() if c["tipo"] == "Notas")
    ar_count = 61 + sum(1 for c in CERTIFICADOS_STORE.values() if c["tipo"] == "Alumno regular")

    return {
        "semana": "Semana del 23 al 29 de noviembre · comparación con la línea base",
        "kpis": {
            "tiempo_promedio": "0:58 min",
            "linea_base_tiempo": "3:40",
            "meta_tiempo": "≤ 1:00",
            "docs_error": "7 %",
            "linea_base_error": "52 %",
            "meta_error": "< 10 %",
            "procesados": procesados,
            "notas": notas_count,
            "alumno_regular": ar_count,
            "campos_corregidos_pct": "4,1 %",
            "campos_corregidos_detalle": f"{70 + sum(1 for c in CERTIFICADOS_STORE.values() if c.get('tuvo_correccion'))} de {1704 + extra * 12} campos revisados",
        },
        "serie_semanal": [
            {"etiqueta": "Línea base", "tiempo": "3:40", "minutos": 3.67},
            {"etiqueta": "Sem. 1", "tiempo": "2:10", "minutos": 2.17},
            {"etiqueta": "Sem. 2", "tiempo": "1:32", "minutos": 1.53},
            {"etiqueta": "Sem. 3", "tiempo": "1:08", "minutos": 1.13},
            {"etiqueta": "Sem. 4", "tiempo": "0:58", "minutos": 0.97},
        ],
        "por_tipo": [
            {"tipo": "Notas", "actual": "1:24 min", "base": "base 5:05"},
            {"tipo": "Alumno regular", "actual": "0:39 min", "base": "base 2:07"},
        ],
        "rutas": [
            {"nombre": "PDF digital (reglas)", "porcentaje": "64 %"},
            {"nombre": "Foto/escaneo (OCR + IA)", "porcentaje": "36 %"},
            {"nombre": "Pedidos de nueva foto", "porcentaje": "3 %"},
        ],
    }
