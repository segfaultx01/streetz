import catalog from "./screen-catalog.json";
import type { UITranslate } from "./use-ui-translation";

const fixedKeys = new Map(Object.entries(catalog).map(([key, text]) => [text, key]));

export function translateFixedUIText(text: string, ui: UITranslate): string {
  const key = fixedKeys.get(text);
  if (key) return ui(key);
  const limit = /^company scope entry #\d+ (?:raw|normalized) value too long: max (\d+) characters$/.exec(text);
  if (limit) return ui("screen.scopeCharacterLimit", { count: Number(limit[1]) });
  return text;
}

export function repeaterGroupLabel(group: { id: string; name: string }, ui: UITranslate): string {
  return group.id === "default" && group.name === "Default" ? translateFixedUIText(group.name, ui) : group.name;
}
