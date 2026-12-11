import type { ESTree, Scope, SourceCode } from "@oxlint/plugins";

function isGlobalReflect(sourceCode: SourceCode, expression: ESTree.Expression): boolean {
  if (expression.type !== "Identifier" || expression.name !== "Reflect") return false;
  if (sourceCode.isGlobalReference(expression)) return true;
  // Exact shortcut, not a summary of the walk below: a reference the runtime
  // did not mark global resolves either to a variable with a definition (a
  // local `Reflect`) or, when the chain holds no `Reflect` at all, to a
  // defs-less variable in the global scope -- and that predeclared-global
  // variable is exactly what `isGlobalReference` reports, so reaching here
  // with one means the walk would return it and the answer is false. The
  // walk only separates "declared locally" from "predeclared global", and
  // the runtime already made that separation; what survives it is the
  // `variable === null` arm, a chain that ends without finding the name,
  // which preserves upstream's treatment of an unresolved `Reflect` as the
  // global one.
  let scope: Scope | null = sourceCode.getScope(expression);
  while (scope !== null && scope.type !== "global") {
    if (scope.set.has(expression.name)) return false;
    scope = scope.upper;
  }
  return scope === null;
}

const ALL_REFLECT_METHODS: readonly string[] = ["get", "call", "construct", "apply"];

/** Reports whether a call target names one method on the global Reflect object. */
export function isGlobalReflectMethodCall(
  sourceCode: SourceCode,
  callee: ESTree.Expression,
  methodName: string,
): boolean {
  return (
    reflectMethodName(callee) === methodName &&
    "object" in callee &&
    isGlobalReflect(sourceCode, callee.object)
  );
}

function reflectMethodName(callee: ESTree.Expression): string | null {
  if (!("property" in callee) || !("computed" in callee)) return null;
  const property = callee.property;
  return callee.computed
    ? property.type === "Literal" && typeof property.value === "string"
      ? property.value
      : null
    : property.type === "Identifier"
      ? property.name
      : null;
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
  methods: readonly string[] = ALL_REFLECT_METHODS,
): string | null {
  // The method name is read before the global test: for every ordinary call
  // in the tree it is not a Reflect method at all, and the scope walk the
  // global test runs (isGlobalReference plus the chain walk) is the expensive
  // half. Reading the name first pays that walk only for Reflect-method-shaped
  // callees, and for the rest it is a property read and a set lookup.
  const name = reflectMethodName(callee);
  if (name === null || !methods.includes(name) || !("object" in callee)) return null;
  if (!isGlobalReflect(sourceCode, callee.object)) return null;
  return name;
}
