import { useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueries, useQuery } from '@tanstack/react-query';
import { MultiSelect, type MultiSelectOption } from '@hy2scale/ui';
import { getGeoPlaces } from '@/api/storage';
import { geoLang } from '@/hooks/useGeo';
import { CountryFlag, countryName } from '@/components/CountryFlag';
import { splitPlaces, joinPlaces } from './places';

const fold = (s: string) => s.toLowerCase();

const placesQuery = (country: string, region: string, lang: string) => ({
  queryKey: ['geoPlaces', country, region, lang],
  queryFn: () => getGeoPlaces(country, region, lang),
  staleTime: 10 * 60_000,
  retry: false,
  // the node makes the list when it is first asked for
  refetchInterval: (q: { state: { data?: { state: string } } }) => (q.state.data?.state === 'building' ? 1500 : false as const),
});

/** The options, before them the chosen values the database does not have, and the chosen ones spelt as in it. */
function withChosen(options: MultiSelectOption[], chosen: string[]) {
  const known = new Map(options.map((o) => [fold(o.value), o.value]));
  const missing = chosen.filter((v) => !known.has(fold(v)));
  return {
    options: [...missing.map((v) => ({ value: v, label: v.slice(v.lastIndexOf('/') + 1) })), ...options],
    value: chosen.map((v) => known.get(fold(v)) ?? v),
  };
}

/**
 * The places of a dst_geo condition in up to three steps: countries, then
 * regions of these, then cities of the regions. What has nothing chosen
 * below it stands for all of it. `text` is the plain field: there without
 * a city database, while its list is being made, and once typed in.
 */
export default function PlacePicker({ values, onChange, text }: {
  values: string[]; onChange: (v: string[]) => void; text: (onChange: (v: string[]) => void) => ReactNode;
}) {
  const { t, i18n } = useTranslation();
  const lang = geoLang(i18n.language);
  const [typed, setTyped] = useState(false);
  const chosen = splitPlaces(values);

  const top = useQuery(placesQuery('', '', lang));
  const regionLists = useQueries({ queries: chosen.countries.map((cc) => placesQuery(cc, '', lang)) });
  const cityLists = useQueries({
    queries: chosen.regions.map((r) => placesQuery(r.slice(0, r.indexOf('/')), r.slice(r.indexOf('/') + 1), lang)),
  });

  const building = top.data?.state === 'building';
  if (typed || top.isError || building || top.data?.state === 'none') {
    return (
      <>
        {text((v) => { setTyped(true); onChange(v); })}
        {building && !typed && <div className="place-wait" data-testid="place-building">{t('policy.place.building')}</div>}
      </>
    );
  }

  const byName = (x: MultiSelectOption, y: MultiSelectOption) => x.label.localeCompare(y.label, lang);
  // the databases lack some languages: the browser has the countries' names
  const nameOf = (code: string, name = code) => { const n = countryName(code, lang); return n === code ? name : n; };

  const country = withChosen((top.data?.items ?? []).map((c) => (
    { value: c.key, label: nameOf(c.key, c.name), detail: c.key, icon: <CountryFlag code={c.key} /> })).sort(byName), chosen.countries);
  const several = chosen.countries.length > 1;
  const region = withChosen(chosen.countries.flatMap((cc, i) => (regionLists[i]?.data?.items ?? []).map((r) => (
    { value: `${cc}/${r.key}`, label: r.name, detail: several ? nameOf(cc) : undefined, icon: several ? <CountryFlag code={cc} /> : undefined })).sort(byName)), chosen.regions);
  const regionLabel = new Map(region.options.map((o) => [o.value, o.label]));
  const city = withChosen(region.value.flatMap((r, i) => (cityLists[i]?.data?.items ?? []).map((c) => (
    { value: `${r}/${c.key}`, label: c.name, detail: region.value.length > 1 ? regionLabel.get(r) : undefined })).sort(byName)), chosen.cities);

  const set = (countries: string[], regions: string[], cities: string[]) => onChange(joinPlaces(countries, regions, cities));
  return (
    <div className="place-pick" data-testid="place-pick">
      <MultiSelect testId="place-country" options={country.options} value={country.value}
        placeholder={t('policy.place.country')} onChange={(v) => set(v, region.value, city.value)} />
      {country.value.length > 0 && region.options.length > 0 && (
        <MultiSelect testId="place-region" options={region.options} value={region.value}
          placeholder={t('policy.place.allRegions')} onChange={(v) => set(country.value, v, city.value)} />
      )}
      {region.value.length > 0 && city.options.length > 0 && (
        <MultiSelect testId="place-city" options={city.options} value={city.value}
          placeholder={t('policy.place.allCities')} onChange={(v) => set(country.value, region.value, v)} />
      )}
    </div>
  );
}
