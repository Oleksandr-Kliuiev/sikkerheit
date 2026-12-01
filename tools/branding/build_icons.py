"""Export the shared Vardahei symbol. Pillow is a developer export tool, never a client dependency."""
import hashlib
import json
from pathlib import Path
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / 'src/Agent/Branding'


def render(data, size, app=False, template=False, dark=False):
    scale = 4
    image = Image.new('RGBA', (size * scale, size * scale))
    draw = ImageDraw.Draw(image)
    if app:
        draw.rounded_rectangle((0, 0, size * scale - 1, size * scale - 1), radius=size * scale * .22, fill='#f5f6f8')
    width = size * (.76 if app else .96)
    factor = width / 90
    left = (size - width) / 2
    top = (size - 56 * factor) / 2
    for shape in data['shapes']:
        fill = '#000000' if template else shape['fill']
        if dark and not template and fill != '#176e91':
            fill = '#b5bec8' if fill == '#3f3f43' else '#8392a1'
        points = [((left + x * factor) * scale, (top + y * factor) * scale) for x, y in shape['points']]
        draw.polygon(points, fill=fill)
    return image.resize((size, size), Image.Resampling.LANCZOS)


def main():
    data = json.loads((OUTPUT / 'mark.json').read_text())
    for dark in (False, True):
        render(data, 512, dark=dark).save(OUTPUT / ('mark-dark.png' if dark else 'mark.png'))
    render(data, 64, template=True).save(OUTPUT / 'menu-template.png')
    app = render(data, 1024, app=True)
    app.save(OUTPUT / 'app.png')
    app.save(OUTPUT / 'app.ico', sizes=[(n, n) for n in (16, 20, 24, 32, 48, 64, 128, 256)])
    app.save(OUTPUT / 'app.icns')
    red, green, blue, alpha = render(data, 32, app=True).split()
    (OUTPUT / 'tray.argb').write_bytes(Image.merge('RGBA', (alpha, red, green, blue)).tobytes())
    for size in (16, 24, 32, 48, 64, 128, 256, 512):
        path = OUTPUT / 'hicolor' / f'{size}x{size}' / 'apps'
        path.mkdir(parents=True, exist_ok=True)
        render(data, size, app=True).save(path / 'no.vardahei.sikkerheit.png')
    shapes = ''.join('<polygon fill="' + s['fill'] + '" points="' + ' '.join(f'{x},{y}' for x, y in s['points']) + '"/>' for s in data['shapes'])
    (OUTPUT / 'mark.svg').write_text('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 90 56">' + shapes + '</svg>\n')
    scalable = OUTPUT / 'hicolor/scalable/apps'
    scalable.mkdir(parents=True, exist_ok=True)
    (scalable / 'no.vardahei.sikkerheit.svg').write_text('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 112 112"><rect width="112" height="112" rx="25" fill="#f5f6f8"/><g transform="translate(11 28)">' + shapes + '</g></svg>\n')
    files = {str(p.relative_to(OUTPUT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(OUTPUT.rglob('*')) if p.is_file() and p.name not in ('manifest.json', 'README.md')}
    (OUTPUT / 'manifest.json').write_text(json.dumps(files, indent=2) + '\n')


if __name__ == '__main__':
    main()
