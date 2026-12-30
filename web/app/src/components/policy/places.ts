/*
 * dst_geo values: a country ("CC"), a region of it ("CC/Region") or a city
 * of that ("CC/Region/City"), regions and cities by their English names,
 * compared without case. A value covers everything below it.
 */

const fold = (s: string) => s.toLowerCase();

export interface Places {
  /** "CC" */
  countries: string[];
  /** "CC/Region" */
  regions: string[];
  /** "CC/Region/City" */
  cities: string[];
}

/** The values as the choices of each level; one a broader value covers is left out. */
export function splitPlaces(values: string[]): Places {
  const all = values.map((v) => {
    const [cc, region = '', ...city] = v.split('/').map((p) => p.trim());
    return [cc.toUpperCase(), region, city.join('/')].filter(Boolean);
  }).filter((p) => p.length > 0);
  const whole = new Set(all.map((p) => fold(p.join('/'))));
  const levels: Map<string, string>[] = [new Map(), new Map(), new Map()];
  for (const p of all) {
    if (p.some((_, i) => i > 0 && whole.has(fold(p.slice(0, i).join('/'))))) continue;
    p.forEach((_, i) => {
      const v = p.slice(0, i + 1).join('/');
      if (!levels[i].has(fold(v))) levels[i].set(fold(v), v);
    });
  }
  const [countries, regions, cities] = levels.map((m) => [...m.values()]);
  return { countries, regions, cities };
}

/** The values of the choices: of each branch the deepest; what is below nothing chosen goes. */
export function joinPlaces(countries: string[], regions: string[], cities: string[]): string[] {
  const below = (up: string, list: string[]) => list.filter((v) => fold(v).startsWith(`${fold(up)}/`));
  const deepest = (up: string, list: string[]) => { const d = below(up, list); return d.length ? d : [up]; };
  return countries.flatMap((cc) => deepest(cc, regions).flatMap((r) => (r === cc ? [cc] : deepest(r, cities))));
}

/**
 * Places typed as one line, separated by commas or new lines (bare country
 * codes also by spaces). Names may hold both: a part that does not begin
 * with a country code belongs to the name before it.
 */
export function parsePlaces(s: string): string[] {
  const out: string[] = [];
  for (const part of s.split(/[,\n]+/).map((p) => p.trim()).filter(Boolean)) {
    const last = out.length - 1;
    if (!part.includes('/') && !/^[a-z]{2}(\s+[a-z]{2})*$/i.test(part) && out[last]?.includes('/')) out[last] += `, ${part}`;
    else if (!part.includes('/')) out.push(...part.split(/\s+/));
    else out.push(part);
  }
  return out;
}
