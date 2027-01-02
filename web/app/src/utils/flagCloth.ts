// A flag as cloth: the flat drawing with folds and their light and shade, one
// picture per country, made when it is first asked for.

const W = 492, H = 328, EDGE = 26; // EDGE: what the folds may take from outside the picture
const made = new Map<string, string>();
const making = new Map<string, Promise<string>>();

/** The picture, if it was made before. */
export const clothNow = (code: string) => made.get(code);

/** The flag `svg` (viewBox only, 3:2) as a picture of cloth. */
export function cloth(code: string, svg: string): Promise<string> {
  let p = making.get(code);
  if (!p) making.set(code, (p = draw(svg).then((u) => { made.set(code, u); return u; })));
  return p;
}

async function draw(svg: string): Promise<string> {
  const img = new Image();
  const w = W + 2 * EDGE, h = H + 2 * EDGE;
  // some browsers draw an SVG without a size of its own as nothing
  img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg.replace('<svg ', `<svg width="${w}" height="${h}" preserveAspectRatio="none" `));
  await img.decode();
  const flat = canvas(w, h), out = canvas(W, H);
  flat.drawImage(img, 0, 0, w, h);
  const a = flat.getImageData(0, 0, w, h).data;
  const pic = out.createImageData(W, H), b = pic.data;
  for (let y = 0; y < H; y++) {
    for (let x = 0; x < W; x++) {
      const u = x / W, v = y / H;
      const fold = u * 11.5 + v * 2.6 + Math.sin(v * 3.1) * .5;
      // where this point of the cloth comes from (between four points)
      const sx = Math.min(w - 2, Math.max(0, x + EDGE + Math.cos(fold * .9) * 6));
      const sy = Math.min(h - 2, Math.max(0, y + EDGE + Math.sin(fold) * 13 * (.45 + .55 * u)));
      const x0 = sx | 0, y0 = sy | 0, fx = sx - x0, fy = sy - y0;
      const n = (y0 * w + x0) * 4, below = n + w * 4, to = (y * W + x) * 4;
      const light = Math.cos(fold + .5) * .17 + Math.cos(fold * 2.1 + v * 2) * .04;
      for (let c = 0; c < 3; c++) {
        const e = (a[n + c] * (1 - fx) + a[n + 4 + c] * fx) * (1 - fy) + (a[below + c] * (1 - fx) + a[below + 4 + c] * fx) * fy;
        b[to + c] = light > 0 ? e + (255 - e) * light * .75 : e * (1 + light * 1.25);
      }
      b[to + 3] = 255;
    }
  }
  out.putImageData(pic, 0, 0);
  return out.canvas.toDataURL('image/webp', .9);
}

function canvas(w: number, h: number): CanvasRenderingContext2D {
  const c = document.createElement('canvas');
  c.width = w;
  c.height = h;
  return c.getContext('2d', { willReadFrequently: true })!;
}
