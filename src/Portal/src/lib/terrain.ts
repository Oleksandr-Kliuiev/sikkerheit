/** Decorative elevation from the motion study. Only point colour encodes freshness. */
const hill = (x: number, center: number, size: number) => Math.exp(-(((x - center) / size) ** 2));
const fraction = (n: number) => n - Math.floor(n);
const ease = (n: number) => 1 - (1 - Math.min(1, n)) ** 4;

function elevation(u: number, v: number, time: number, intro: number) {
  const q = u + Math.sin(time * .63) * .018 * (v - .32) + Math.sin(v * 4.1 + time * .38) * .022;
  const peaks = .353 * hill(q, .383 - v * .195, .127) * hill(v, .24, .49)
    + .44 * hill(q, .73 + v * .23, .129 + v * .052) * hill(v, .3, .45)
    + .31 * hill(q, .64 - v * .24, .18) * hill(v, .83, .28)
    + .23 * hill(q, .91 + v * .07, .14) * hill(v, .79, .27);
  const detail = .058 * Math.sin(25 * q - v * 6 + time * .54) + .02 * Math.sin(51 * q + 8 * v + time * .33);
  return .56 + .62 * v + .08 * Math.cos(4 * v + u * 10 - time * .42) - intro * (peaks + detail);
}

/** The two named points are HTML links. The rest are drawn in one pass, never one DOM node per customer. */
export function paintTerrain(canvas: HTMLCanvasElement, fresh: number, unnamed: number, reduced: boolean) {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  let width = 0;
  let height = 0;
  let frame = 0;
  let elapsed = 0;
  let previous = 0;
  let visible = true;
  let rows = 0;
  let steps = 0;
  let mesh = new Float32Array();
  let crest: CanvasGradient;

  function draw(g: CanvasRenderingContext2D) {
    const time = elapsed / 1000;
    const intro = reduced ? 1 : ease(time / 1.1);
    const y = (u: number, v: number) => height * elevation(u, v, time, intro) + (1 - intro) * 30;
    const stride = steps + 1;
    g.clearRect(0, 0, width, height);
    for (let j = 0; j <= rows; j++) {
      const v = j / rows;
      g.beginPath();
      for (let i = 0; i <= steps; i++) {
        const u = i / steps;
        const level = y(u, v);
        mesh[j * stride + i] = level;
        g.lineTo(width * u, level);
      }
      g.strokeStyle = crest;
      g.lineWidth = j % 12 === 0 ? 1.35 : .8;
      g.globalAlpha = .16 + .56 * hill(v, .26, .27) + .38 * hill(v, .79, .17);
      g.stroke();
      g.lineTo(width, height);
      g.lineTo(0, height);
      g.fillStyle = '#0518420c';
      g.fill();
    }
    g.globalAlpha = 1;
    g.strokeStyle = '#41d8ff33';
    g.lineWidth = .7;
    g.fillStyle = '#aaf9fc80';
    g.beginPath();
    for (let i = 0; i <= steps; i += 2) {
      const x = width * i / steps;
      g.moveTo(x, mesh[i]!);
      for (let j = 2; j <= rows; j += 2) {
        const h = mesh[j * stride + i]!;
        g.lineTo(x, h);
        if ((i + j) % 4 === 0) g.fillRect(x, h, 1.2, 1.2);
      }
    }
    g.stroke();
    const inset = height < 180 ? .04 : .21;
    for (let i = 0; i < fresh + unnamed; i++) {
      const u = inset + fraction(i * .618 + .073) * (.98 - inset);
      const v = .04 + fraction(i * .733 + .06) * .70;
      const gap = i < unnamed;
      const radius = gap ? 3.5 : 1.95 + .8 * Math.sin(i * 9.2 + time * 1.4);
      const x = u * width;
      const cy = y(u, v);
      g.beginPath();
      g.arc(x, cy, radius * 2.3, 0, Math.PI * 2);
      g.fillStyle = gap ? '#ffbf363b' : '#18e8ff40';
      g.fill();
      g.beginPath();
      g.arc(x, cy, radius, 0, Math.PI * 2);
      g.fillStyle = gap ? '#ffc654' : '#bdfbff';
      g.fill();
    }
  }

  const tick = (now: number) => {
    if (!previous || now - previous >= 1000 / 24) {
      if (previous) elapsed += Math.min(100, now - previous);
      previous = now;
      draw(ctx);
    }
    frame = requestAnimationFrame(tick);
  };
  const sync = () => {
    cancelAnimationFrame(frame);
    previous = 0;
    if (document.hidden || !visible || !width || !height) return;
    if (reduced) draw(ctx);
    else frame = requestAnimationFrame(tick);
  };
  const resize = () => {
    width = canvas.clientWidth;
    height = canvas.clientHeight;
    const scale = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
    ctx.setTransform(scale, 0, 0, scale, 0, 0);
    steps = Math.max(60, Math.ceil(width / 5));
    rows = height < 180 ? 44 : 78;
    mesh = new Float32Array((rows + 1) * (steps + 1));
    crest = ctx.createLinearGradient(0, 0, width, 0);
    for (const [at, color] of [[0, '#266abb'], [.18, '#468eff'], [.34, '#43d5ff'], [.51, '#227fff'],
      [.68, '#3694ff'], [.81, '#4af4ec'], [.95, '#24bde4'], [1, '#358af7']] as const) crest.addColorStop(at, color);
    sync();
  };
  const size = new ResizeObserver(resize);
  size.observe(canvas);
  const viewport = new IntersectionObserver(([entry]) => {
    visible = Boolean(entry?.isIntersecting);
    sync();
  });
  viewport.observe(canvas);
  document.addEventListener('visibilitychange', sync);
  return () => {
    cancelAnimationFrame(frame);
    size.disconnect();
    viewport.disconnect();
    document.removeEventListener('visibilitychange', sync);
  };
}
