import catalog from "./screen-catalog.json";
import type { UITranslate } from "./use-ui-translation";

const shippedNames: Record<string, readonly string[]> = {
  goals: ["Goal decomposition"],
  planner: ["Planner"],
  mainagent: ["Main Agent"],
  worker: ["Worker"],
  auto: ["Auto"],
  asset_mapper: ["Asset mapper"],
  pentest: ["Pentest"],
  retester: ["Finding Retest"],
};

export function agentDisplayName(agent: { key: string; name: string }, ui: (key: string) => string): string {
  return shippedNames[agent.key]?.includes(agent.name) ? ui(`builtinAgent.${agent.key}.name`) : agent.name;
}

const shippedDescriptions = new Map(
  Object.entries(catalog)
    .filter(([key]) => key.startsWith("builtinAgentDescription."))
    .map(([key, text]) => [text, key]),
);

export function agentDisplayDescription(agent: { key: string; description?: string }, ui: UITranslate): string {
  const text = agent.description ?? "";
  const key = shippedNames[agent.key] ? shippedDescriptions.get(text) : undefined;
  return key ? ui(key) : text;
}
