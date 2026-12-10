/**
 * Test helper: one verb of the plugin's `/sentrook` command, as a command definition of its own, so a test can call
 * `verbCommand(commands, "grants").handler({ ...ctx, args: "list" })` the way the owner types `/sentrook grants list`.
 * Everything else (`requiredScopes`, `acceptsArgs`) is `/sentrook`'s own.
 */
export function verbCommand(commands: Record<string, any>, verb: string): any {
  const def = commands.sentrook;
  if (!def) throw new Error("/sentrook is not registered");
  return {
    ...def,
    handler: (ctx: Record<string, unknown> = {}) =>
      def.handler({ ...ctx, args: `${verb} ${typeof ctx.args === "string" ? ctx.args : ""}`.trim() }),
  };
}
