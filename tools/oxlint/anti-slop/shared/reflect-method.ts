import type { ESTree, Scope, SourceCode, Variable } from "@oxlint/plugins";

function resolveVariable(
  sourceCode: SourceCode,
  identifier: ESTree.IdentifierReference,
): Variable | null {
  let scope: Scope | null = sourceCode.getScope(identifier);
  while (scope !== null) {
    const variable = scope.set.get(identifier.name);
    if (variable !== undefined) return variable;
    scope = scope.upper;
  }
  return null;
}

function isGlobalReflect(sourceCode: SourceCode, expression: ESTree.Expression): boolean {
  if (expression.type !== "Identifier" || expression.name !== "Reflect") return false;
  if (sourceCode.isGlobalReference(expression)) return true;
  const variable = resolveVariable(sourceCode, expression);
  return variable === null || variable.defs.length === 0;
}

/** Reports whether a call target names one method on the global Reflect object. */
export function isGlobalReflectMethodCall(
  sourceCode: SourceCode,
  callee: ESTree.Expression,
  methodName: string,
): boolean {
  return reflectMethodOf(sourceCode, callee, [methodName]) !== null;
}

/**
 * The method a callee names on the global Reflect object, or null when it
 * names none of `methods`.
 *
 * One probe for a rule that bans several spellings: the global test is the
 * expensive half (a scope walk per candidate), and spelling the three bans as
 * three calls re-ran it three times per CallExpression -- for every ordinary
 * call in the tree, which the first spelling already ruled out. Naming the
 * method once and asking which of a fixed set it is pays the walk once.
 */
export function reflectMethodOf(
  sourceCode: SourceCode,
  callee: ESTree.Expression,
  methods: readonly string[] = ["get", "call", "construct", "apply"],
): string | null {
  if (!("property" in callee) || !("object" in callee) || !("computed" in callee)) return null;
  if (!isGlobalReflect(sourceCode, callee.object)) return null;
  const property = callee.property;
  const name = callee.computed
    ? property.type === "Literal" && typeof property.value === "string"
      ? property.value
      : null
    : property.type === "Identifier"
      ? property.name
      : null;
  if (name === null || !methods.includes(name)) return null;
  return name;
}
