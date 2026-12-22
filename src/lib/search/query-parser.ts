import { SecurityEvent } from "@/types/security";

export class QueryParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "QueryParseError";
  }
}

export const MAX_QUERY_LENGTH = 500;
export const MAX_AST_NODES = 25;

type CanonicalField =
  | "eventType"
  | "sourceIp"
  | "account"
  | "severity"
  | "action"
  | "httpMethod"
  | "httpPath"
  | "httpStatus"
  | "geoCountry"
  | "asn"
  | "userAgent"
  | "eventSource";

type Operator = ":" | "=" | "!=" | ">" | ">=" | "<" | "<=";

const FIELD_ALIASES: Record<string, { field: CanonicalField; type: "string" | "number" | "enum" }> = {
  eventtype: { field: "eventType", type: "string" },
  type: { field: "eventType", type: "string" },
  sourceip: { field: "sourceIp", type: "string" },
  ip: { field: "sourceIp", type: "string" },
  account: { field: "account", type: "string" },
  user: { field: "account", type: "string" },
  severity: { field: "severity", type: "enum" },
  action: { field: "action", type: "enum" },
  outcome: { field: "action", type: "enum" },
  httpmethod: { field: "httpMethod", type: "string" },
  method: { field: "httpMethod", type: "string" },
  httppath: { field: "httpPath", type: "string" },
  path: { field: "httpPath", type: "string" },
  httpstatus: { field: "httpStatus", type: "number" },
  status: { field: "httpStatus", type: "number" },
  statuscode: { field: "httpStatus", type: "number" },
  geocountry: { field: "geoCountry", type: "string" },
  country: { field: "geoCountry", type: "string" },
  asn: { field: "asn", type: "string" },
  useragent: { field: "userAgent", type: "string" },
  eventsource: { field: "eventSource", type: "string" },
  source: { field: "eventSource", type: "string" },
};

const SQLI_REJECT_PATTERNS = [
  /;\s*(?:drop|delete|insert|update|alter|create|exec|union)\b/i,
  /\/\*[\s\S]*\*\//,
  /(?:^|\s)--(?:\s|$)/,
  /\bunion\s+(?:all\s+)?select\b/i,
  /'\s*or\s*'?\d/i,
];

export type QueryAstNode =
  | { kind: "AND"; left: QueryAstNode; right: QueryAstNode }
  | { kind: "OR"; left: QueryAstNode; right: QueryAstNode }
  | { kind: "NOT"; child: QueryAstNode }
  | {
      kind: "TERM";
      field: CanonicalField;
      fieldType: "string" | "number" | "enum";
      op: Operator;
      value: string | number;
    };

interface Token {
  type: "LPAREN" | "RPAREN" | "AND" | "OR" | "NOT" | "EXPR";
  raw: string;
}

function tokenizeQuery(input: string): Token[] {
  const trimmed = input.trim();
  if (trimmed.length > MAX_QUERY_LENGTH) {
    throw new QueryParseError(`Query exceeds maximum length of ${MAX_QUERY_LENGTH} characters.`);
  }

  for (const pat of SQLI_REJECT_PATTERNS) {
    if (pat.test(trimmed)) {
      throw new QueryParseError("Query rejected: unsafe SQL-like syntax is disallowed.");
    }
  }

  const tokens: Token[] = [];
  let i = 0;

  while (i < trimmed.length) {
    const ch = trimmed[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "(") {
      tokens.push({ type: "LPAREN", raw: "(" });
      i++;
      continue;
    }
    if (ch === ")") {
      tokens.push({ type: "RPAREN", raw: ")" });
      i++;
      continue;
    }

    // Read expression token, supporting quoted RHS such as field:"foo bar"
    let buf = "";
    let inQuotes = false;
    while (i < trimmed.length) {
      const c = trimmed[i];
      if (c === '"') {
        inQuotes = !inQuotes;
        buf += c;
        i++;
        continue;
      }
      if (!inQuotes && (/\s/.test(c) || c === "(" || c === ")")) {
        break;
      }
      buf += c;
      i++;
    }

    if (inQuotes) {
      throw new QueryParseError("Unclosed quotation mark in search query.");
    }

    const upper = buf.toUpperCase();
    if (upper === "AND") {
      tokens.push({ type: "AND", raw: buf });
    } else if (upper === "OR") {
      tokens.push({ type: "OR", raw: buf });
    } else if (upper === "NOT") {
      tokens.push({ type: "NOT", raw: buf });
    } else if (buf.startsWith("-") && buf.length > 1) {
      tokens.push({ type: "NOT", raw: "-" });
      tokens.push({ type: "EXPR", raw: buf.slice(1) });
    } else {
      tokens.push({ type: "EXPR", raw: buf });
    }
  }

  return tokens;
}

function parseExpression(raw: string): QueryAstNode {
  const match = raw.match(/^([a-zA-Z0-9_]+)\s*(>=|<=|!=|:|=|>|<)\s*(.+)$/);
  if (!match) {
    throw new QueryParseError(
      `Invalid search expression '${raw}'. Expected allowlisted 'field:value' or 'field>=number'.`
    );
  }

  const [, rawField, opStr, rawVal] = match;
  const spec = FIELD_ALIASES[rawField.toLowerCase()];
  if (!spec) {
    throw new QueryParseError(
      `Unknown or disallowed search field '${rawField}'.`
    );
  }

  let cleanVal = rawVal.trim();
  if (cleanVal.startsWith('"') && cleanVal.endsWith('"') && cleanVal.length >= 2) {
    cleanVal = cleanVal.slice(1, -1);
  }
  if (!cleanVal) {
    throw new QueryParseError(`Empty value for field '${rawField}'.`);
  }

  const op = opStr as Operator;

  if (spec.type === "number") {
    const num = Number(cleanVal);
    if (!Number.isFinite(num)) {
      throw new QueryParseError(`Field '${rawField}' requires a numeric value.`);
    }
    return { kind: "TERM", field: spec.field, fieldType: "number", op, value: num };
  }

  if (op === ">" || op === ">=" || op === "<" || op === "<=") {
    throw new QueryParseError(`Comparison operator '${op}' is only valid for numeric/status fields.`);
  }

  if (spec.type === "enum") {
    cleanVal = cleanVal.toUpperCase();
  }

  return { kind: "TERM", field: spec.field, fieldType: spec.type, op, value: cleanVal };
}

/**
 * Parses a safe structured query string into an AST with node-count cap.
 */
export function parseSearchQuery(input?: string | null): QueryAstNode | null {
  if (!input || !input.trim()) return null;
  const tokens = tokenizeQuery(input);
  if (tokens.length === 0) return null;

  let pos = 0;
  let nodeCount = 0;

  function bumpNode() {
    nodeCount += 1;
    if (nodeCount > MAX_AST_NODES) {
      throw new QueryParseError(`Query exceeds maximum complexity of ${MAX_AST_NODES} terms.`);
    }
  }

  function peek(): Token | undefined {
    return tokens[pos];
  }

  function consume(): Token {
    return tokens[pos++];
  }

  function parseOr(): QueryAstNode {
    let left = parseAnd();
    while (peek()?.type === "OR") {
      consume();
      const right = parseAnd();
      bumpNode();
      left = { kind: "OR", left, right };
    }
    return left;
  }

  function parseAnd(): QueryAstNode {
    let left = parseNot();
    while (
      peek() &&
      peek()!.type !== "OR" &&
      peek()!.type !== "RPAREN"
    ) {
      if (peek()!.type === "AND") {
        consume();
      }
      const right = parseNot();
      bumpNode();
      left = { kind: "AND", left, right };
    }
    return left;
  }

  function parseNot(): QueryAstNode {
    if (peek()?.type === "NOT") {
      consume();
      const child = parseNot();
      bumpNode();
      return { kind: "NOT", child };
    }
    return parsePrimary();
  }

  function parsePrimary(): QueryAstNode {
    const t = peek();
    if (!t) {
      throw new QueryParseError("Unexpected end of search query.");
    }
    if (t.type === "LPAREN") {
      consume();
      const inner = parseOr();
      if (peek()?.type !== "RPAREN") {
        throw new QueryParseError("Missing closing ')' in search query.");
      }
      consume();
      return inner;
    }
    if (t.type === "EXPR") {
      consume();
      bumpNode();
      return parseExpression(t.raw);
    }
    throw new QueryParseError(`Unexpected token '${t.raw}' in search query.`);
  }

  const ast = parseOr();
  if (pos < tokens.length) {
    throw new QueryParseError(`Unexpected trailing token '${tokens[pos].raw}'.`);
  }
  return ast;
}

/**
 * Compiles parsed AST strictly into parameterized Prisma `where` object.
 * Never builds SQL strings.
 */
export function compileAstToPrismaWhere(ast: QueryAstNode | null): Record<string, unknown> {
  if (!ast) return {};

  switch (ast.kind) {
    case "AND":
      return { AND: [compileAstToPrismaWhere(ast.left), compileAstToPrismaWhere(ast.right)] };
    case "OR":
      return { OR: [compileAstToPrismaWhere(ast.left), compileAstToPrismaWhere(ast.right)] };
    case "NOT":
      return { NOT: compileAstToPrismaWhere(ast.child) };
    case "TERM": {
      const { field, fieldType, op, value } = ast;
      if (field === "eventSource") {
        const strVal = String(value);
        if (op === "!=") {
          return { eventSource: { name: { not: strVal } } };
        }
        return op === "="
          ? { eventSource: { name: { equals: strVal, mode: "insensitive" } } }
          : { eventSource: { name: { contains: strVal, mode: "insensitive" } } };
      }

      if (fieldType === "number") {
        const num = Number(value);
        if (op === ">" ) return { [field]: { gt: num } };
        if (op === ">=") return { [field]: { gte: num } };
        if (op === "<") return { [field]: { lt: num } };
        if (op === "<=") return { [field]: { lte: num } };
        if (op === "!=") return { [field]: { not: num } };
        return { [field]: num };
      }

      if (fieldType === "enum") {
        const strVal = String(value);
        if (op === "!=") return { NOT: { [field]: strVal } };
        return { [field]: strVal };
      }

      const strVal = String(value);
      if (op === "!=") return { NOT: { [field]: { equals: strVal, mode: "insensitive" } } };
      if (op === "=") return { [field]: { equals: strVal, mode: "insensitive" } };
      return { [field]: { contains: strVal, mode: "insensitive" } };
    }
  }
}

/**
 * Evaluates parsed AST safely against an in-memory SecurityEvent.
 */
export function evaluateAstOnEvent(ast: QueryAstNode | null, ev: SecurityEvent): boolean {
  if (!ast) return true;

  switch (ast.kind) {
    case "AND":
      return evaluateAstOnEvent(ast.left, ev) && evaluateAstOnEvent(ast.right, ev);
    case "OR":
      return evaluateAstOnEvent(ast.left, ev) || evaluateAstOnEvent(ast.right, ev);
    case "NOT":
      return !evaluateAstOnEvent(ast.child, ev);
    case "TERM": {
      const { field, fieldType, op, value } = ast;
      const meta = (ev.metadata || {}) as Record<string, unknown>;
      let rawFieldVal: unknown;

      switch (field) {
        case "httpMethod":
          rawFieldVal = ev.httpMethod ?? meta.method;
          break;
        case "httpPath":
          rawFieldVal = ev.httpPath ?? meta.path;
          break;
        case "httpStatus":
          rawFieldVal = ev.httpStatus ?? meta.statusCode;
          break;
        default:
          rawFieldVal = (ev as unknown as Record<string, unknown>)[field];
      }

      if (fieldType === "number") {
        const actual = typeof rawFieldVal === "number" ? rawFieldVal : Number(rawFieldVal);
        const target = Number(value);
        if (!Number.isFinite(actual)) return op === "!=";
        if (op === ">") return actual > target;
        if (op === ">=") return actual >= target;
        if (op === "<") return actual < target;
        if (op === "<=") return actual <= target;
        if (op === "!=") return actual !== target;
        return actual === target;
      }

      const actualStr = String(rawFieldVal ?? "").toLowerCase();
      const targetStr = String(value).toLowerCase();
      if (op === "!=") return actualStr !== targetStr;
      if (op === "=" || fieldType === "enum") return actualStr === targetStr;
      return actualStr.includes(targetStr);
    }
  }
}
