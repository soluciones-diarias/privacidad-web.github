# -*- coding: utf-8 -*-
"""
analizar.py - Abre una página en un navegador real (Chromium, sin ventana) y registra
todo lo que esa página hace con el visitante:

  - Cookies que deja (propias y de terceros, duración, flags)
  - Datos que guarda en el navegador (localStorage / sessionStorage)
  - A qué otros dominios envía peticiones (terceros) y de qué tipo son
  - Rastreadores conocidos (analítica, publicidad, redes sociales, antifraude)
  - Técnicas de huella digital (canvas, WebGL, audio, fuentes, WebRTC, etc.)
    y QUÉ script las usa

Uso:
  python analizar.py https://www.mercadolibre.com.pe/  [id_reporte]
Salida:
  docs/reportes/<id>.json  (+ captura <id>.jpg)  y actualiza docs/reportes/indice.json
"""

import os
import re
import sys
import json
import time
import ipaddress
import socket
import urllib.parse
from datetime import datetime, timezone, timedelta

BASE = os.path.dirname(os.path.abspath(__file__))
DIR_REPORTES = os.path.join(BASE, "docs", "reportes")
ZONA = timezone(timedelta(hours=-5))
ESPERA_SEG = 12          # tiempo que se deja "vivir" la página tras cargar

# Dominios de segundo nivel por país (para saber cuál es el dominio "dueño")
SLD = {"com", "net", "org", "gob", "gov", "edu", "co", "ac", "nom", "mil", "int", "info"}

# Dominios que pertenecen a la misma empresa (no se cuentan como "terceros")
GRUPOS = {
    "Mercado Libre": ["mercadolibre", "mercadopago", "mercadolivre", "mlstatic", "meli.com", "mercadoshops", "mercadoenvios"],
    "Google": ["google.", "googleapis", "gstatic", "youtube", "ytimg", "googleusercontent", "ggpht", "doubleclick", "googletagmanager", "google-analytics", "googlesyndication", "googleadservices"],
    "Meta": ["facebook", "fbcdn", "instagram", "whatsapp", "fbsbx"],
    "Microsoft": ["microsoft", "live.com", "msn.com", "bing.com", "office", "azure", "msftauth", "clarity.ms", "linkedin", "licdn"],
    "Amazon": ["amazon.", "media-amazon", "ssl-images-amazon", "amazon-adsystem", "primevideo"],
    "Falabella": ["falabella", "sodimac", "tottus", "linio", "fazil", "cmr"],
    "Intercorp": ["plazavea", "promart", "oechsle", "vivanda", "inkafarma", "interbank", "realplaza"],
    "Cencosud": ["wong.pe", "metro.pe", "cencosud", "paris.cl", "jumbo"],
    "Ripley": ["ripley", "simple.ripley"],
    "TikTok": ["tiktok", "byteoversea", "ibytedtos", "tiktokcdn"],
}


def grupo_de(host):
    h = (host or "").lower()
    for nombre, pats in GRUPOS.items():
        if any(p in h for p in pats):
            return nombre
    return None


# Cookies conocidas por su nombre: (prefijo, servicio, categoría)
COOKIES_CONOCIDAS = [
    ("_d2id", "Identificador de dispositivo (Mercado Libre / Mercado Pago)", "identificador"),
    ("_ga", "Google Analytics (identificador de visitante)", "analitica"),
    ("_gid", "Google Analytics", "analitica"),
    ("_gcl", "Google Ads (conversiones)", "publicidad"),
    ("_fbp", "Meta Pixel (identificador de navegador)", "social"),
    ("_fbc", "Meta Pixel (clic en anuncio)", "social"),
    ("_ttp", "TikTok Pixel", "social"),
    ("_tt_", "TikTok Pixel", "social"),
    ("_hj", "Hotjar (graba sesiones)", "analitica"),
    ("_clck", "Microsoft Clarity", "analitica"),
    ("_clsk", "Microsoft Clarity", "analitica"),
    ("_uet", "Microsoft Ads", "publicidad"),
    ("_pin", "Pinterest", "social"),
    ("_scid", "Snapchat", "social"),
    ("ajs_", "Segment", "analitica"),
    ("mp_", "Mixpanel", "analitica"),
    ("amplitude", "Amplitude", "analitica"),
    ("_dd_s", "Datadog RUM", "analitica"),
    ("optanon", "OneTrust (aviso de cookies)", "consentimiento"),
    ("cookieconsent", "Aviso de cookies", "consentimiento"),
    ("_px", "HUMAN / PerimeterX (antibots)", "antifraude"),
    ("datadome", "DataDome (antibots)", "antifraude"),
    ("_abck", "Akamai Bot Manager (huella del dispositivo)", "antifraude"),
    ("bm_sz", "Akamai Bot Manager", "antifraude"),
    ("bm_sv", "Akamai Bot Manager", "antifraude"),
    ("ak_bmsc", "Akamai Bot Manager", "antifraude"),
    ("__cf_bm", "Cloudflare Bot Management", "antifraude"),
    ("cf_clearance", "Cloudflare (verificación antibots)", "antifraude"),
    ("incap_ses", "Imperva (antibots)", "antifraude"),
    ("visid_incap", "Imperva (identificador de visitante)", "antifraude"),
    ("device_id", "Identificador de dispositivo", "identificador"),
    ("deviceid", "Identificador de dispositivo", "identificador"),
    ("did", "Identificador de dispositivo (probable)", "identificador"),
    ("_mldata", "Melidata (analítica de Mercado Libre)", "analitica"),
]


def cookie_conocida(nombre):
    n = nombre.lower()
    for pref, srv, cat in COOKIES_CONOCIDAS:
        if pref == "did":
            if n in ("did", "_did"):
                return srv, cat
        elif n.startswith(pref):
            return srv, cat
    return None, None


# ------------------------------------------------------------------ catálogo
# patrón (parte del dominio) -> (empresa / servicio, categoría)
CATALOGO = [
    # Analítica
    ("google-analytics.com", "Google Analytics", "analitica"),
    ("analytics.google.com", "Google Analytics", "analitica"),
    ("googletagmanager.com", "Google Tag Manager", "analitica"),
    ("clarity.ms", "Microsoft Clarity (graba sesiones)", "analitica"),
    ("hotjar.com", "Hotjar (graba sesiones)", "analitica"),
    ("hotjar.io", "Hotjar (graba sesiones)", "analitica"),
    ("mouseflow.com", "Mouseflow (graba sesiones)", "analitica"),
    ("fullstory.com", "FullStory (graba sesiones)", "analitica"),
    ("smartlook", "Smartlook (graba sesiones)", "analitica"),
    ("newrelic.com", "New Relic", "analitica"),
    ("nr-data.net", "New Relic", "analitica"),
    ("segment.com", "Segment", "analitica"),
    ("segment.io", "Segment", "analitica"),
    ("mixpanel.com", "Mixpanel", "analitica"),
    ("amplitude.com", "Amplitude", "analitica"),
    ("datadoghq", "Datadog RUM", "analitica"),
    ("browser-intake", "Datadog RUM", "analitica"),
    ("sentry.io", "Sentry (errores)", "analitica"),
    ("dynatrace", "Dynatrace", "analitica"),
    ("scorecardresearch.com", "comScore", "analitica"),
    ("quantserve.com", "Quantcast", "analitica"),
    ("cloudflareinsights.com", "Cloudflare Web Analytics", "analitica"),
    ("melidata", "Melidata (analítica propia de Mercado Libre)", "analitica"),
    ("web-monitoring", "Monitoreo de navegación", "analitica"),
    ("o11y", "Monitoreo (OpenTelemetry)", "analitica"),
    ("otel", "Monitoreo (OpenTelemetry)", "analitica"),
    ("/collect", "Recolección de eventos", "analitica"),
    ("telemetry", "Telemetría", "analitica"),
    ("beacon", "Beacon de analítica", "analitica"),
    # Publicidad
    ("doubleclick.net", "Google Ads / DoubleClick", "publicidad"),
    ("googleadservices.com", "Google Ads", "publicidad"),
    ("googlesyndication.com", "Google AdSense", "publicidad"),
    ("adservice.google", "Google Ads", "publicidad"),
    ("criteo", "Criteo", "publicidad"),
    ("taboola.com", "Taboola", "publicidad"),
    ("outbrain.com", "Outbrain", "publicidad"),
    ("adnxs.com", "Xandr / AppNexus", "publicidad"),
    ("rubiconproject.com", "Magnite", "publicidad"),
    ("pubmatic.com", "PubMatic", "publicidad"),
    ("amazon-adsystem.com", "Amazon Ads", "publicidad"),
    ("bing.com/bat", "Microsoft Ads", "publicidad"),
    ("bat.bing.com", "Microsoft Ads", "publicidad"),
    ("adsrvr.org", "The Trade Desk", "publicidad"),
    ("rtbhouse", "RTB House", "publicidad"),
    ("smartadserver", "Smart AdServer", "publicidad"),
    # Redes sociales
    ("facebook.net", "Meta Pixel (Facebook/Instagram)", "social"),
    ("facebook.com/tr", "Meta Pixel (Facebook/Instagram)", "social"),
    ("connect.facebook", "Meta (Facebook)", "social"),
    ("analytics.tiktok.com", "TikTok Pixel", "social"),
    ("tiktok.com", "TikTok", "social"),
    ("snap.licdn.com", "LinkedIn Insight", "social"),
    ("linkedin.com", "LinkedIn", "social"),
    ("ads-twitter.com", "X / Twitter Ads", "social"),
    ("static.ads-twitter", "X / Twitter Ads", "social"),
    ("pinterest.com", "Pinterest", "social"),
    ("pinimg.com", "Pinterest", "social"),
    ("sc-static.net", "Snapchat Pixel", "social"),
    # Antifraude / antibots / huella del dispositivo
    ("fingerprint.com", "Fingerprint (huella del dispositivo)", "antifraude"),
    ("fpjs.io", "FingerprintJS (huella del dispositivo)", "antifraude"),
    ("fpcdn.io", "FingerprintJS (huella del dispositivo)", "antifraude"),
    ("online-metrix.net", "ThreatMetrix / LexisNexis (huella del dispositivo)", "antifraude"),
    ("h.online-metrix", "ThreatMetrix / LexisNexis (huella del dispositivo)", "antifraude"),
    ("siftscience.com", "Sift (antifraude)", "antifraude"),
    ("sift.com", "Sift (antifraude)", "antifraude"),
    ("forter.com", "Forter (antifraude)", "antifraude"),
    ("riskified.com", "Riskified (antifraude)", "antifraude"),
    ("signifyd.com", "Signifyd (antifraude)", "antifraude"),
    ("kount.net", "Kount (antifraude)", "antifraude"),
    ("iovation.com", "iovation / TransUnion (huella del dispositivo)", "antifraude"),
    ("iesnare.com", "iovation / TransUnion (huella del dispositivo)", "antifraude"),
    ("seon.io", "SEON (antifraude)", "antifraude"),
    ("perimeterx", "HUMAN / PerimeterX (antibots)", "antifraude"),
    ("px-cdn.net", "HUMAN / PerimeterX (antibots)", "antifraude"),
    ("px-cloud.net", "HUMAN / PerimeterX (antibots)", "antifraude"),
    ("datadome.co", "DataDome (antibots)", "antifraude"),
    ("captcha-delivery.com", "DataDome (antibots)", "antifraude"),
    ("kasada", "Kasada (antibots)", "antifraude"),
    ("arkoselabs.com", "Arkose Labs (antibots)", "antifraude"),
    ("funcaptcha.com", "Arkose Labs (antibots)", "antifraude"),
    ("hcaptcha.com", "hCaptcha", "antifraude"),
    ("recaptcha", "Google reCAPTCHA (evalúa si eres humano)", "antifraude"),
    ("gstatic.com/recaptcha", "Google reCAPTCHA", "antifraude"),
    ("challenges.cloudflare.com", "Cloudflare Turnstile", "antifraude"),
    ("incapsula", "Imperva (antibots)", "antifraude"),
    ("imperva", "Imperva (antibots)", "antifraude"),
    ("akamaihd.net/sensor", "Akamai Bot Manager", "antifraude"),
    ("bmak", "Akamai Bot Manager", "antifraude"),
    ("shape", "F5 Shape (antibots)", "antifraude"),
    ("mercadopago.com/security", "Mercado Pago (seguridad del dispositivo)", "antifraude"),
    ("mercadopago.com/v2/security", "Mercado Pago (seguridad del dispositivo)", "antifraude"),
    # Consentimiento / soporte / otros
    ("onetrust", "OneTrust (aviso de cookies)", "consentimiento"),
    ("cookielaw.org", "OneTrust (aviso de cookies)", "consentimiento"),
    ("cookiebot.com", "Cookiebot (aviso de cookies)", "consentimiento"),
    ("didomi", "Didomi (aviso de cookies)", "consentimiento"),
    ("usercentrics", "Usercentrics (aviso de cookies)", "consentimiento"),
    ("zendesk", "Zendesk (chat de soporte)", "soporte"),
    ("intercom", "Intercom (chat)", "soporte"),
    ("tawk.to", "Tawk.to (chat)", "soporte"),
    ("salesforce", "Salesforce", "marketing"),
    ("hubspot", "HubSpot (marketing)", "marketing"),
    ("braze", "Braze (marketing)", "marketing"),
    ("onesignal", "OneSignal (notificaciones)", "marketing"),
    ("appsflyer", "AppsFlyer (atribución)", "marketing"),
    ("adjust.com", "Adjust (atribución)", "marketing"),
    ("branch.io", "Branch (atribución)", "marketing"),
]

DESCRIP_CATEGORIA = {
    "analitica": "Mide lo que haces en la página (clics, tiempo, a veces graba la sesión).",
    "publicidad": "Te identifica para mostrarte anuncios y medir conversiones.",
    "social": "Le cuenta a la red social que visitaste la página (aunque no hagas clic).",
    "antifraude": "Genera una huella de tu dispositivo para detectar bots, fraude o cuentas múltiples.",
    "consentimiento": "Gestiona el aviso de cookies.",
    "soporte": "Chat o soporte al cliente.",
    "marketing": "Marketing, notificaciones o atribución de campañas.",
    "cdn": "Contenido técnico (imágenes, librerías, fuentes).",
    "identificador": "Te asigna un identificador único y duradero para reconocer tu navegador/dispositivo.",
    "otro": "Tercero no catalogado.",
}

# Script que se inyecta ANTES que la página: vigila las técnicas de huella digital
VIGILANTE = r"""
(() => {
  const reg = [];
  Object.defineProperty(window, '__huellas', { value: reg, enumerable: false });
  const origen = () => {
    const pila = (new Error().stack || '').split('\n').slice(2);
    for (const l of pila) {
      const m = l.match(/(https?:\/\/[^\s)]+?):\d+:\d+/);
      if (m) return m[1];
    }
    return '(script en línea)';
  };
  const anotar = (tecnica, detalle) => {
    try {
      const o = origen();
      if (reg.length < 500 && !reg.some(r => r.t === tecnica && r.o === o && r.d === detalle))
        reg.push({ t: tecnica, o, d: detalle || '' });
    } catch (e) {}
  };
  const envolver = (obj, prop, tecnica, detalleFn) => {
    try {
      const orig = obj[prop];
      if (typeof orig !== 'function') return;
      obj[prop] = function (...args) {
        anotar(tecnica, detalleFn ? detalleFn.apply(this, args) : '');
        return orig.apply(this, args);
      };
    } catch (e) {}
  };
  const envolverGetter = (obj, prop, tecnica) => {
    try {
      const d = Object.getOwnPropertyDescriptor(obj, prop);
      if (!d || !d.get) return;
      Object.defineProperty(obj, prop, { ...d, get() { anotar(tecnica, prop); return d.get.call(this); } });
    } catch (e) {}
  };
  // Canvas
  envolver(HTMLCanvasElement.prototype, 'toDataURL', 'canvas', () => 'toDataURL');
  envolver(HTMLCanvasElement.prototype, 'toBlob', 'canvas', () => 'toBlob');
  envolver(CanvasRenderingContext2D.prototype, 'getImageData', 'canvas', () => 'getImageData');
  envolver(CanvasRenderingContext2D.prototype, 'measureText', 'fuentes', () => 'measureText');
  // WebGL (tarjeta gráfica)
  for (const C of [window.WebGLRenderingContext, window.WebGL2RenderingContext]) {
    if (!C) continue;
    envolver(C.prototype, 'getParameter', 'webgl', p => (p === 37445 || p === 37446) ? 'modelo de GPU' : '');
    envolver(C.prototype, 'getExtension', 'webgl', n => n === 'WEBGL_debug_renderer_info' ? 'WEBGL_debug_renderer_info' : '');
    envolver(C.prototype, 'readPixels', 'webgl', () => 'readPixels');
  }
  // Audio
  if (window.OfflineAudioContext) envolver(OfflineAudioContext.prototype, 'startRendering', 'audio', () => 'OfflineAudioContext');
  if (window.AudioContext) envolver(AudioContext.prototype, 'createOscillator', 'audio', () => 'createOscillator');
  if (window.AudioContext) envolver(AudioContext.prototype, 'createDynamicsCompressor', 'audio', () => 'createDynamicsCompressor');
  // WebRTC (puede revelar IP)
  if (window.RTCPeerConnection) {
    const R = window.RTCPeerConnection;
    window.RTCPeerConnection = function (...a) { anotar('webrtc', 'RTCPeerConnection'); return new R(...a); };
    window.RTCPeerConnection.prototype = R.prototype;
  }
  // Datos del equipo
  for (const p of ['hardwareConcurrency', 'deviceMemory', 'platform', 'plugins', 'mimeTypes', 'languages', 'webdriver', 'maxTouchPoints']) {
    envolverGetter(Navigator.prototype, p, 'navegador');
  }
  if (navigator.userAgentData) envolver(Object.getPrototypeOf(navigator.userAgentData), 'getHighEntropyValues', 'navegador', () => 'userAgentData (alta precisión)');
  for (const p of ['width', 'height', 'colorDepth', 'availWidth', 'availHeight']) envolverGetter(Screen.prototype, p, 'pantalla');
  if (navigator.getBattery) envolver(Navigator.prototype, 'getBattery', 'bateria', () => 'getBattery');
  if (navigator.mediaDevices) envolver(Object.getPrototypeOf(navigator.mediaDevices), 'enumerateDevices', 'dispositivos', () => 'enumerateDevices');
  if (navigator.permissions) envolver(Object.getPrototypeOf(navigator.permissions), 'query', 'permisos', d => (d && d.name) || '');
  if (document.fonts && document.fonts.check) envolver(Object.getPrototypeOf(document.fonts), 'check', 'fuentes', () => 'document.fonts.check');
  envolver(Intl.DateTimeFormat.prototype, 'resolvedOptions', 'zona_horaria', () => 'zona horaria');
})();
"""

DESCRIP_TECNICA = {
    "canvas": "Dibuja una imagen oculta y lee los píxeles: cada equipo la dibuja un poco distinto.",
    "webgl": "Consulta tu tarjeta gráfica (modelo y cómo renderiza).",
    "audio": "Procesa un sonido inaudible: cada equipo da un resultado ligeramente distinto.",
    "fuentes": "Mide textos para saber qué tipografías tienes instaladas.",
    "webrtc": "Abre una conexión WebRTC (puede revelar tu IP real aunque uses VPN).",
    "navegador": "Lee datos del equipo: núcleos, memoria, plataforma, idiomas, plugins.",
    "pantalla": "Lee tamaño y profundidad de color de la pantalla.",
    "bateria": "Consulta el estado de la batería.",
    "dispositivos": "Lista cámaras/micrófonos/parlantes conectados.",
    "permisos": "Consulta qué permisos le diste al sitio.",
    "zona_horaria": "Lee tu zona horaria.",
}


# ------------------------------------------------------------------ utilidades
def dominio_dueño(host):
    host = (host or "").lower().strip(".")
    if not host or re.fullmatch(r"[\d.]+", host):
        return host
    partes = host.split(".")
    if len(partes) >= 3 and len(partes[-1]) == 2 and partes[-2] in SLD:
        return ".".join(partes[-3:])
    return ".".join(partes[-2:])


def clasificar(url_o_host):
    texto = url_o_host.lower()
    for patron, nombre, cat in CATALOGO:
        if patron in texto:
            return nombre, cat
    if any(x in texto for x in ("cdn", "static", "fonts.", "gstatic", "cloudfront", "akamai", "jsdelivr",
                                 "unpkg", "cloudflare", "fastly", "img", "images", "assets")):
        return None, "cdn"
    return None, "otro"


def url_permitida(url):
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        return False
    try:
        for info in socket.getaddrinfo(p.hostname, None):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False
    except socket.gaierror:
        return False
    return True


def ahora():
    return datetime.now(ZONA)


# ------------------------------------------------------------------ análisis
def analizar(url, id_reporte, permitir_local=False):
    from playwright.sync_api import sync_playwright

    if not permitir_local and not url_permitida(url):
        raise ValueError("URL no permitida (debe ser http/https pública).")

    host_principal = urllib.parse.urlparse(url).hostname or ""
    dueño = dominio_dueño(host_principal)
    peticiones = []
    t0 = time.time()

    with sync_playwright() as pw:
        nav = pw.chromium.launch(headless=True, args=["--disable-blink-features=AutomationControlled"])
        ctx = nav.new_context(
            locale="es-PE", timezone_id="America/Lima", viewport={"width": 1366, "height": 768},
            user_agent=("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"))
        ctx.add_init_script(VIGILANTE)
        pagina = ctx.new_page()
        pagina.on("request", lambda r: peticiones.append(
            {"url": r.url, "tipo": r.resource_type, "metodo": r.method}))

        error_carga = None
        try:
            pagina.goto(url, wait_until="domcontentloaded", timeout=45000)
        except Exception as e:
            error_carga = str(e).splitlines()[0][:200]
        try:
            pagina.wait_for_load_state("networkidle", timeout=15000)
        except Exception:
            pass
        # simula una visita: desplazarse un poco y esperar
        for _ in range(3):
            try:
                pagina.mouse.wheel(0, 900)
            except Exception:
                pass
            time.sleep(1.2)
        time.sleep(ESPERA_SEG)

        url_final = pagina.url
        titulo = ""
        huellas, almacen = [], {"localStorage": [], "sessionStorage": []}
        try:
            titulo = pagina.title()
            huellas = pagina.evaluate("window.__huellas || []")
            almacen = pagina.evaluate("""() => {
                const leer = s => { try { return Object.keys(s).map(k => ({clave: k, tamaño: (s.getItem(k) || '').length})); } catch (e) { return []; } };
                return { localStorage: leer(localStorage), sessionStorage: leer(sessionStorage) };
            }""")
        except Exception:
            pass
        # huellas de iframes (muchos antifraude corren en iframes)
        for fr in pagina.frames[1:]:
            try:
                huellas += fr.evaluate("window.__huellas || []")
            except Exception:
                pass
        cookies = ctx.cookies()
        os.makedirs(DIR_REPORTES, exist_ok=True)
        captura = f"{id_reporte}.jpg"
        try:
            pagina.screenshot(path=os.path.join(DIR_REPORTES, captura), type="jpeg", quality=55)
        except Exception:
            captura = None
        nav.close()

    host_final = urllib.parse.urlparse(url_final).hostname or host_principal
    dueños_propios = {dueño, dominio_dueño(host_final)}
    grupo_sitio = grupo_de(host_final) or grupo_de(host_principal)

    def relacion(host):
        if dominio_dueño(host) in dueños_propios:
            return "propia"
        if grupo_sitio and grupo_de(host) == grupo_sitio:
            return "grupo"
        return "tercero"

    # ---- terceros
    terceros, propios_rastreo = {}, {}
    for r in peticiones:
        h = urllib.parse.urlparse(r["url"]).hostname or ""
        if not h:
            continue
        rel = relacion(h)
        nombre, cat = clasificar(r["url"])
        if rel == "propia":
            if nombre and cat in ("analitica", "antifraude", "marketing"):
                propios_rastreo.setdefault(nombre, {"servicio": nombre, "categoria": cat, "dominios": set()})["dominios"].add(h)
            continue
        d = terceros.setdefault(h, {"dominio": h, "dueño": dominio_dueño(h), "servicio": nombre,
                                    "categoria": cat, "peticiones": 0, "tipos": {},
                                    "relacion": rel, "grupo": grupo_sitio if rel == "grupo" else grupo_de(h)})
        d["peticiones"] += 1
        d["tipos"][r["tipo"]] = d["tipos"].get(r["tipo"], 0) + 1
        if nombre and not d["servicio"]:
            d["servicio"], d["categoria"] = nombre, cat
    lista_terceros = sorted(terceros.values(), key=lambda x: (-x["peticiones"]))

    # ---- cookies
    lista_cookies = []
    for c in cookies:
        rel = relacion(c["domain"].lstrip("."))
        propia = rel == "propia"
        nombre_srv, cat = cookie_conocida(c["name"])
        if not nombre_srv and not propia:
            nombre_srv, cat = clasificar(c["domain"])
        exp = c.get("expires", -1)
        dias = None if exp in (-1, None) or exp <= 0 else round((exp - time.time()) / 86400, 1)
        lista_cookies.append({
            "nombre": c["name"], "dominio": c["domain"], "propia": propia, "relacion": rel,
            "servicio": nombre_srv, "categoria": cat,
            "dias": dias, "segura": c.get("secure"), "httpOnly": c.get("httpOnly"),
            "sameSite": c.get("sameSite"), "tamaño": len(c.get("value", "")),
        })
    lista_cookies.sort(key=lambda x: (x["propia"], x["dominio"], x["nombre"]))

    # ---- huellas digitales agrupadas por técnica y script
    tecnicas = {}
    for h in huellas:
        t = tecnicas.setdefault(h["t"], {"tecnica": h["t"], "descripcion": DESCRIP_TECNICA.get(h["t"], ""),
                                         "scripts": {}, "detalles": set()})
        srv = None
        if h["o"].startswith("http"):
            srv = clasificar(h["o"])[0]
        s = t["scripts"].setdefault(h["o"], {"script": h["o"], "servicio": srv})
        if h.get("d"):
            t["detalles"].add(h["d"])
    lista_tecnicas = []
    for t in tecnicas.values():
        lista_tecnicas.append({"tecnica": t["tecnica"], "descripcion": t["descripcion"],
                               "detalles": sorted(t["detalles"])[:10],
                               "scripts": list(t["scripts"].values())[:15]})
    orden = ["canvas", "webgl", "audio", "fuentes", "webrtc", "dispositivos", "bateria",
             "navegador", "pantalla", "permisos", "zona_horaria"]
    lista_tecnicas.sort(key=lambda x: orden.index(x["tecnica"]) if x["tecnica"] in orden else 99)

    # ---- servicios detectados (resumen)
    servicios = {}
    for d in lista_terceros:
        if d["servicio"]:
            s = servicios.setdefault(d["servicio"], {"servicio": d["servicio"], "categoria": d["categoria"],
                                                     "descripcion": DESCRIP_CATEGORIA.get(d["categoria"], ""),
                                                     "dominios": []})
            s["dominios"].append(d["dominio"])
    for p_ in propios_rastreo.values():
        s = servicios.setdefault(p_["servicio"], {"servicio": p_["servicio"], "categoria": p_["categoria"],
                                                  "descripcion": DESCRIP_CATEGORIA.get(p_["categoria"], ""),
                                                  "dominios": []})
        s["dominios"] += sorted(p_["dominios"])
    for c in lista_cookies:
        if c["servicio"] and c["categoria"] not in (None, "cdn", "otro"):
            s = servicios.setdefault(c["servicio"], {"servicio": c["servicio"], "categoria": c["categoria"],
                                                     "descripcion": DESCRIP_CATEGORIA.get(c["categoria"], ""),
                                                     "dominios": []})
            if c["dominio"] not in s["dominios"]:
                s["dominios"].append(c["dominio"])
    ids_dispositivo = sorted({c["dominio"] for c in lista_cookies if c["categoria"] == "identificador"})
    fuertes = {"canvas", "webgl", "audio", "fuentes", "webrtc"}
    usa_huella = [t["tecnica"] for t in lista_tecnicas if t["tecnica"] in fuertes]

    resumen = {
        "peticiones_total": len(peticiones),
        "dominios_terceros": len(lista_terceros),
        "empresas_terceras": len({d["dueño"] for d in lista_terceros if d["relacion"] == "tercero"}),
        "dominios_grupo": sum(1 for d in lista_terceros if d["relacion"] == "grupo"),
        "cookies_total": len(lista_cookies),
        "cookies_terceros": sum(1 for c in lista_cookies if c["relacion"] == "tercero"),
        "cookies_grupo": sum(1 for c in lista_cookies if c["relacion"] == "grupo"),
        "grupo": grupo_sitio,
        "id_dispositivo_dominios": ids_dispositivo,
        "cookies_mas_1_año": sum(1 for c in lista_cookies if c["dias"] and c["dias"] > 365),
        "almacenamiento_local": len(almacen.get("localStorage", [])),
        "rastreadores": len(servicios),
        "por_categoria": {},
        "tecnicas_huella": usa_huella,
    }
    for s in servicios.values():
        resumen["por_categoria"][s["categoria"]] = resumen["por_categoria"].get(s["categoria"], 0) + 1

    # ---- nivel de rastreo (orientativo)
    puntos = (min(len(servicios), 15) * 3 + len(usa_huella) * 6 + min(resumen["cookies_terceros"], 20)
              + resumen["por_categoria"].get("antifraude", 0) * 4
              + (8 if ids_dispositivo else 0) + min(len(ids_dispositivo), 5) * 2
              + resumen["cookies_mas_1_año"])
    nivel = "bajo" if puntos < 12 else "medio" if puntos < 35 else "alto" if puntos < 60 else "muy alto"

    reporte = {
        "id": id_reporte, "url": url, "url_final": url_final, "titulo": titulo,
        "fecha": ahora().isoformat(timespec="minutes"), "duracion_seg": round(time.time() - t0),
        "error_carga": error_carga, "captura": captura, "nivel": nivel, "puntos": puntos,
        "resumen": resumen,
        "servicios": sorted(servicios.values(), key=lambda s: s["categoria"]),
        "huellas": lista_tecnicas,
        "terceros": lista_terceros,
        "cookies": lista_cookies,
        "almacenamiento": almacen,
        "nota": ("Visita simulada sin iniciar sesión y sin aceptar el aviso de cookies; "
                 "al aceptar o iniciar sesión, normalmente se cargan más rastreadores."),
    }
    return reporte


def guardar(reporte):
    os.makedirs(DIR_REPORTES, exist_ok=True)
    with open(os.path.join(DIR_REPORTES, f"{reporte['id']}.json"), "w", encoding="utf-8") as fh:
        json.dump(reporte, fh, ensure_ascii=False, indent=1)
    ruta_idx = os.path.join(DIR_REPORTES, "indice.json")
    try:
        with open(ruta_idx, encoding="utf-8") as fh:
            indice = json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        indice = []
    indice = [i for i in indice if i["id"] != reporte["id"]]
    indice.insert(0, {"id": reporte["id"], "url": reporte["url"], "titulo": reporte["titulo"],
                      "fecha": reporte["fecha"], "nivel": reporte["nivel"],
                      "rastreadores": reporte["resumen"]["rastreadores"],
                      "cookies": reporte["resumen"]["cookies_total"],
                      "huella": reporte["resumen"]["tecnicas_huella"]})
    with open(ruta_idx, "w", encoding="utf-8") as fh:
        json.dump(indice[:200], fh, ensure_ascii=False, indent=1)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    url = sys.argv[1].strip()
    if not re.match(r"^https?://", url):
        url = "https://" + url
    id_reporte = sys.argv[2] if len(sys.argv) > 2 else ahora().strftime("%Y%m%d-%H%M%S")
    id_reporte = re.sub(r"[^A-Za-z0-9_-]", "", id_reporte)[:40] or ahora().strftime("%Y%m%d-%H%M%S")
    permitir_local = os.getenv("PERMITIR_LOCAL") == "1"
    try:
        rep = analizar(url, id_reporte, permitir_local)
    except Exception as e:
        rep = {"id": id_reporte, "url": url, "fecha": ahora().isoformat(timespec="minutes"),
               "error": str(e)[:300], "titulo": "", "nivel": "error",
               "resumen": {"rastreadores": 0, "cookies_total": 0, "tecnicas_huella": []}}
    guardar(rep)
    print(json.dumps({k: rep.get(k) for k in ("id", "url", "nivel", "error")}, ensure_ascii=False))
    if rep.get("resumen"):
        print(json.dumps(rep["resumen"], ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
