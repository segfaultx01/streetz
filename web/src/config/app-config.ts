import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Streetz",
  version: packageJson.version,
  copyright: `© ${currentYear}, Streetz.`,
  meta: {
    title: "Streetz — Autonomous Pentesting Console",
    description: "An LLM-powered autonomous penetration testing console",
  },
};
