# 🕵️ ¿Qué ve una web de mí?

Web (GitHub Pages) con dos secciones:

1. **Lo que ven de mí** – muestra todo lo que cualquier página puede leer de tu navegador al entrar
   (IP pública, ubicación aproximada, proveedor, equipo, tarjeta gráfica, fuentes, huellas canvas/audio,
   WebRTC, permisos) y calcula tu **huella digital**, con recomendaciones personalizadas.
   También explica lo que una web **no** puede ver (MAC, cuenta de Google, IP local).
2. **Analizar una página** – pegas una URL y un navegador real (Chromium) la visita en GitHub Actions:
   registra cookies, rastreadores (analítica, publicidad, redes sociales, antifraude), técnicas de
   huella digital y **qué script las usa**, a qué empresas envía datos y qué guarda en tu navegador.
   El reporte queda guardado y visible en la web.

## Archivos
- `docs/index.html` → la web
- `analizar.py` → motor de análisis (Playwright)
- `.github/workflows/analizar.yml` → ejecuta el análisis cuando lo pide la web
- `docs/reportes/` → reportes generados (JSON + captura)

## Puesta en marcha
1. **Settings → Pages →** Source: *Deploy from a branch* · Branch: `main` · carpeta `/docs` → Save.
2. Abre la web → pestaña **Analizar una página → Configuración** y sigue los pasos para crear un token
   *fine-grained* con acceso solo a este repositorio (**Actions: Read and write**, **Contents: Read-only**).
   Se guarda solo en tu navegador.
3. Pega una URL y pulsa **Analizar** (1–3 minutos).

También puedes analizar a mano: **Actions → Analizar página → Run workflow**, o en tu PC:
```
pip install playwright && python -m playwright install chromium
python analizar.py https://www.mercadolibre.com.pe/
```

> La visita es simulada: sin iniciar sesión y sin aceptar el aviso de cookies. Al aceptar o iniciar sesión,
> los sitios suelen cargar más rastreadores.
