import { defineRule } from "@oxlint/plugins";

import type { ESTree, SourceCode } from "@oxlint/plugins";

import { lexicalTypeParameterNames } from "../shared/lexical-type-parameters.ts";

type Parameter = ESTree.ParamPattern;
type ParameterOwner =
	| ESTree.ArrowFunctionExpression
	| ESTree.Function
	| ESTree.TSCallSignatureDeclaration
	| ESTree.TSConstructSignatureDeclaration
	| ESTree.TSConstructorType
	| ESTree.TSFunctionType
	| ESTree.TSMethodSignature;

/** Trailing `: object` annotation, stripped per reported parameter; hoisted so it compiles once. */
const OBJECT_ANNOTATION_RE = /\s*:\s*object\s*$/u;

function parameterAnnotation(parameter: Parameter): ESTree.TSTypeAnnotation | null | undefined {
	if (parameter.type === "TSParameterProperty") {
		return parameterAnnotation(parameter.parameter);
	}
	if (parameter.type === "RestElement") {
		return parameter.typeAnnotation ?? parameterAnnotation(parameter.argument);
	}
	if (parameter.type === "AssignmentPattern") {
		return parameter.typeAnnotation ?? parameter.left.typeAnnotation;
	}
	return parameter.typeAnnotation;
}

function parameterName(parameter: Parameter, sourceCode: SourceCode): string {
	return parameter.type === "Identifier"
		? parameter.name
		: sourceCode.getText(parameter).replace(OBJECT_ANNOTATION_RE, "");
}

/** Ban the broad object type on function inputs, including local aliases to object. */
export const noObjectParametersRule = defineRule({
	meta: {
		type: "problem",
		docs: {
			description:
				"Disallow object function parameters; inputs must use an owner-provided type and be parsed at their boundary.",
		},
		messages: {
			objectParameter:
				"Parameter `{{parameter}}` uses the broad `object` type. Accept a named owner type; parse external input at its boundary before calling this function.",
		},
	},
	createOnce(context) {
		// The alias map is rebuilt per Program, never left armed across files:
		// `createOnce` shares this closure across every file the linter runs,
		// and oxlint runs files on parallel threads, so a file whose Program
		// has not fired yet (or whose handlers fire beside a sibling file's)
		// must not read the previous file's aliases. `null` reads as "no map
		// for this file yet", which resolves nothing -- the safe direction,
		// where a stale map would file one file's alias under another's names.
		// `context` itself is swapped per file by the runner, so the current
		// file's map is keyed read-through `context` rather than captured by
		// identity across files.
		let aliases: Map<string, ESTree.TSType> | null = null;

		const resolvesToObject = (
			type: ESTree.TSType,
			shadowedAliases: ReadonlySet<string>,
			visited = new Set<string>(),
		): boolean => {
			if (type.type === "TSObjectKeyword") return true;
			if (type.type === "TSParenthesizedType")
				return resolvesToObject(type.typeAnnotation, shadowedAliases, visited);
			if (type.type === "TSUnionType") {
				return type.types.some((member) =>
					resolvesToObject(member, shadowedAliases, visited),
				);
			}
			if (
				type.type !== "TSTypeReference" ||
				type.typeName.type !== "Identifier" ||
				(type.typeArguments !== null &&
					type.typeArguments !== undefined &&
					type.typeArguments.params.length > 0) ||
				visited.has(type.typeName.name) ||
				shadowedAliases.has(type.typeName.name)
			) {
				return false;
			}
			if (aliases === null) return false;
			const alias = aliases.get(type.typeName.name);
			if (alias === undefined) return false;
			// `visited` is the current alias path, not a memo: adding the hop
			// for the recursion and removing it on the way out answers the
			// same cycle question as copying the set per hop, without an
			// allocation per alias hop on every annotated parameter.
			visited.add(type.typeName.name);
			const resolved = resolvesToObject(alias, shadowedAliases, visited);
			visited.delete(type.typeName.name);
			return resolved;
		};

		const checkParameters = (node: ParameterOwner) => {
			const shadowedAliases = lexicalTypeParameterNames(
				node,
				context.sourceCode.visitorKeys,
			);
			for (const parameter of node.params) {
				const annotation = parameterAnnotation(parameter);
				if (annotation === null || annotation === undefined) continue;
				if (!resolvesToObject(annotation.typeAnnotation, shadowedAliases)) continue;
				context.report({
					node: annotation.typeAnnotation,
					messageId: "objectParameter",
					data: { parameter: parameterName(parameter, context.sourceCode) },
				});
			}
		};

		return {
			Program(node) {
				// A fresh map per file, published whole: a handler for another
				// file reading mid-rebuild sees either the new map or null
				// (resolves nothing), never a half-cleared, half-filled one a
				// clear-then-fill left behind.
				const next = new Map<string, ESTree.TSType>();
				for (const statement of node.body) {
					const declaration =
						statement.type === "ExportNamedDeclaration" ? statement.declaration : statement;
					if (
						declaration?.type === "TSTypeAliasDeclaration" &&
						(declaration.typeParameters === null || declaration.typeParameters === undefined)
					) {
						next.set(declaration.id.name, declaration.typeAnnotation);
					}
				}
				aliases = next;
			},
			// The runner guarantees after this file's Program has finished:
			// the map is unarmed the moment the file is done, so a handler
			// that fires for the next file -- or beside this file's last
			// handlers, if files are ever interleaved -- reads null
			// (resolves nothing) instead of this file's aliases. Arming is
			// Program's alone; teardown is the symmetric half the shared
			// closure needs, because the next file's Program is the only
			// other writer and it runs after that file's handlers start.
			after() {
				aliases = null;
			},
			ArrowFunctionExpression: checkParameters,
			FunctionDeclaration: checkParameters,
			FunctionExpression: checkParameters,
			TSCallSignatureDeclaration: checkParameters,
			TSConstructSignatureDeclaration: checkParameters,
			TSConstructorType: checkParameters,
			TSDeclareFunction: checkParameters,
			TSEmptyBodyFunctionExpression: checkParameters,
			TSFunctionType: checkParameters,
			TSMethodSignature: checkParameters,
		};
	},
});
