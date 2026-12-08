/**
 * Imported first by index.ts. When installed as a Claude Desktop extension (.mcpb), an optional
 * setting the user left empty can arrive as "" or as an unexpanded "${user_config.x}" placeholder.
 * Treat both as "not set" so the code's normal defaults apply.
 */
for (const [key, value] of Object.entries(process.env)) {
  if (value === undefined) continue;
  if (value.trim() === "" || /^\$\{user_config\.[^}]+\}$/.test(value.trim())) delete process.env[key];
}
export {};
