'use strict';
/*
 * MCPGuard TypeScript/JavaScript reachability analyzer.
 *
 * Input  (stdin): JSON array of {path, rel}
 * Output (stdout): {findings: [{file, rule, title, severity, line, trace, sink, what, owasp}],
 *                   covered: [{file, start, end}]}  (line ranges of analysed tool handlers)
 *                  or {"error": "typescript-not-found"}
 *
 * Syntactic (no type checker): tool-handler parameters are taint sources; taint is propagated through
 * assignments, templates, concatenation, containers and same-file calls, and reported when it reaches
 * command execution, eval, filesystem, outbound HTTP or SQL sinks without a recognised guard.
 */
let ts;
try {
  ts = require('typescript');
} catch (e) {
  try {
    ts = require(require.resolve('typescript', { paths: [process.cwd()] }));
  } catch (e2) {
    process.stdout.write(JSON.stringify({ error: 'typescript-not-found' }));
    process.exit(0);
  }
}
const fs = require('fs');
const pathMod = require('path');
const K = ts.SyntaxKind;

const MAX_TRACE = 7;
const MAX_DEPTH = 4;
const SAN = new Set(['parseInt', 'parseFloat', 'Number', 'Boolean', 'encodeURIComponent', 'encodeURI', 'basename',
  'shellEscape', 'quote', 'escape', 'escapeShellArg', 'sanitize', 'sanitizeFilename', 'isNaN', 'isFinite']);
const BOOL_METHODS = new Set(['includes', 'startsWith', 'endsWith', 'test', 'has', 'hasOwnProperty', 'isArray',
  'some', 'every', 'isInteger']);
const SHELL_FUNCS = new Set(['child_process.exec', 'child_process.execSync', 'shelljs.exec',
  'execa.execaCommand', 'execa.execaCommandSync']);
const FILE_FUNCS = new Set(['child_process.execFile', 'child_process.execFileSync', 'child_process.spawn',
  'child_process.spawnSync', 'child_process.fork', 'execa', 'execa.execa', 'execa.execaSync', 'cross-spawn',
  'cross-spawn.spawn', 'cross-spawn.sync']);
const FS_MODS = new Set(['fs', 'fs/promises', 'fs.promises', 'fs-extra']);
const FS_READ = new Set(['readFile', 'readFileSync', 'createReadStream', 'readdir', 'readdirSync', 'stat', 'statSync',
  'lstat', 'access', 'accessSync', 'open', 'openSync', 'opendir', 'readlink', 'existsSync', 'realpath', 'readJson',
  'readJSON']);
const FS_WRITE = new Set(['writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'createWriteStream', 'unlink',
  'unlinkSync', 'rm', 'rmSync', 'rmdir', 'rmdirSync', 'mkdir', 'mkdirSync', 'rename', 'renameSync', 'copyFile',
  'copyFileSync', 'cp', 'cpSync', 'truncate', 'chmod', 'chown', 'outputFile', 'remove', 'move', 'ensureDir',
  'emptyDir', 'symlink', 'link', 'writeJson', 'writeJSON']);
const FS_TWO_PATH = new Set(['rename', 'renameSync', 'copyFile', 'copyFileSync', 'cp', 'cpSync', 'move', 'symlink', 'link']);
const HTTP_MODS = new Set(['axios', 'got', 'node-fetch', 'undici', 'http', 'https', 'ky', 'superagent', 'needle']);
const HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'request', 'fetch']);
const SQL_METHODS = new Set(['query', 'execute', 'exec', 'raw', 'prepare', '$queryRawUnsafe', '$executeRawUnsafe', 'unsafe']);
const DB_RECEIVER = /(^|[._])(db|database|pool|client|conn|connection|knex|sql|sequelize|prisma|cursor|cur|pg|mysql|sqlite|tx|trx|manager)$/i;
const VALIDATOR = /^(assert|validate|check|ensure|verify|require|sanitize|isAllowed|isPermitted|authorize)/i;
const SAFE_ZOD = /^z\.(number|boolean|enum|literal|nativeEnum|coerce\.number|int|bigint|date)\b|\.(regex|uuid|email|datetime|cuid)\(/;

function isFn(n) {
  return !!n && (ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n));
}
function unwrap(n) {
  while (n && (n.kind === K.ParenthesizedExpression || n.kind === K.AsExpression || n.kind === K.NonNullExpression ||
    n.kind === K.TypeAssertionExpression || n.kind === K.SatisfiesExpression)) n = n.expression;
  return n;
}
const mergeTrace = (t, s) => t.concat([s]).slice(-MAX_TRACE);

function analyzeFile(file, rel) {
  const text = fs.readFileSync(file, 'utf8');
  const ext = pathMod.extname(file).toLowerCase();
  const sk = ext === '.tsx' ? ts.ScriptKind.TSX : ext === '.jsx' ? ts.ScriptKind.JSX :
    (ext === '.js' || ext === '.mjs' || ext === '.cjs') ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, sk);
  const findings = new Map();
  const aliases = new Map();
  const funcs = new Map();
  const summaries = new Map();
  const stack = [];
  const line = (n) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
  const normMod = (m) => m.replace(/^node:/, '');

  function requireArg(n) {
    n = unwrap(n);
    if (n && n.kind === K.AwaitExpression) n = unwrap(n.expression);
    if (n && ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === 'require' &&
      n.arguments[0] && ts.isStringLiteralLike(n.arguments[0])) return normMod(n.arguments[0].text);
    return null;
  }

  function resolve(n) {
    n = unwrap(n);
    if (!n) return null;
    if (ts.isIdentifier(n)) return aliases.get(n.text) || n.text;
    if (n.kind === K.ThisKeyword) return 'this';
    if (ts.isPropertyAccessExpression(n)) {
      const b = resolve(n.expression);
      return b ? b + '.' + n.name.text : '?.' + n.name.text;
    }
    return null;
  }

  // ---------------------------------------------------------------- collect
  (function collect(n) {
    if (ts.isImportDeclaration(n) && n.importClause && ts.isStringLiteral(n.moduleSpecifier)) {
      const mod = normMod(n.moduleSpecifier.text);
      const ic = n.importClause;
      if (ic.name) aliases.set(ic.name.text, mod);
      if (ic.namedBindings) {
        if (ts.isNamespaceImport(ic.namedBindings)) aliases.set(ic.namedBindings.name.text, mod);
        else for (const el of ic.namedBindings.elements) aliases.set(el.name.text, mod + '.' + (el.propertyName || el.name).text);
      }
    } else if (ts.isVariableDeclaration(n) && n.initializer) {
      const init = unwrap(n.initializer);
      const req = requireArg(init);
      if (req) {
        if (ts.isIdentifier(n.name)) aliases.set(n.name.text, req);
        else if (ts.isObjectBindingPattern(n.name)) {
          for (const el of n.name.elements) {
            if (ts.isIdentifier(el.name)) aliases.set(el.name.text, req + '.' + ((el.propertyName && el.propertyName.text) || el.name.text));
          }
        }
      } else if (ts.isCallExpression(init) && /promisify$/.test(init.expression.getText(sf)) && init.arguments[0] && ts.isIdentifier(n.name)) {
        const r = resolve(init.arguments[0]);
        if (r) aliases.set(n.name.text, r);
      } else if (isFn(init) && ts.isIdentifier(n.name) && !funcs.has(n.name.text)) funcs.set(n.name.text, init);
    }
    if ((ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name && ts.isIdentifier(n.name) && n.body && !funcs.has(n.name.text)) {
      funcs.set(n.name.text, n);
    }
    ts.forEachChild(n, collect);
  })(sf);

  // ------------------------------------------------------------ tool sources
  const sources = [];
  const strOf = (n) => (n && ts.isStringLiteralLike(n) ? n.text : null);

  function safeKeysFrom(obj) {
    const safe = new Set();
    if (obj && ts.isObjectLiteralExpression(obj)) {
      for (const p of obj.properties) {
        const key = p.name && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) ? p.name.text : null;
        const val = ts.isPropertyAssignment(p) ? p.initializer.getText(sf) : '';
        if (key && SAFE_ZOD.test(val)) safe.add(key);
      }
    }
    return safe;
  }

  (function findSources(n) {
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const name = n.expression.name.text;
      const args = Array.from(n.arguments);
      if (name === 'tool' || name === 'registerTool' || name === 'addTool') {
        const cb = args.slice().reverse().find((a) => isFn(unwrap(a)));
        if (cb) {
          let schema = args[1] && ts.isObjectLiteralExpression(args[1]) ? args[1] : null;
          if (schema && name === 'registerTool') {
            const p = schema.properties.find((q) => q.name && q.name.getText(sf) === 'inputSchema');
            schema = p && ts.isPropertyAssignment(p) && ts.isObjectLiteralExpression(p.initializer) ? p.initializer : null;
          }
          sources.push({ fn: unwrap(cb), name: strOf(args[0]) || '<tool>', safe: safeKeysFrom(schema) });
        }
      } else if (name === 'setRequestHandler' && args.length >= 2 && /CallTool/.test(args[0].getText(sf)) && isFn(unwrap(args[1]))) {
        sources.push({ fn: unwrap(args[1]), name: 'call_tool', safe: null, whole: true });
      }
    }
    if (ts.isObjectLiteralExpression(n)) {
      const props = new Map();
      for (const p of n.properties) if (p.name && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))) props.set(p.name.text, p);
      if (props.has('name') && (props.has('inputSchema') || props.has('parameters') || props.has('description'))) {
        for (const h of ['handler', 'execute', 'run', 'callback', 'fn']) {
          const p = props.get(h);
          if (!p) continue;
          const f = ts.isMethodDeclaration(p) ? p : ts.isPropertyAssignment(p) ? unwrap(p.initializer) : null;
          if (isFn(f)) {
            const nm = props.get('name');
            sources.push({ fn: f, name: ts.isPropertyAssignment(nm) ? strOf(nm.initializer) || '<tool>' : '<tool>', safe: null });
          }
        }
      }
    }
    ts.forEachChild(n, findSources);
  })(sf);

  // ------------------------------------------------------------------- env
  const dotted = (n) => {
    n = unwrap(n);
    if (ts.isIdentifier(n)) return n.text;
    if (ts.isPropertyAccessExpression(n)) { const b = dotted(n.expression); return b ? b + '.' + n.name.text : null; }
    if (ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression)) {
      const b = dotted(n.expression); return b ? b + '.' + n.argumentExpression.text : null;
    }
    return null;
  };

  function mergeEnvs(a, b) {
    const out = new Map();
    for (const k of new Set([...a.keys(), ...b.keys()])) {
      const x = a.get(k), y = b.get(k);
      if (x || y) out.set(k, x || y);
      else if (a.has(k) && b.has(k)) out.set(k, null);
    }
    return out;
  }

  function taint(n, env, depth) {
    n = unwrap(n);
    if (!n) return null;
    switch (n.kind) {
      case K.Identifier:
        return env.get(n.text) || null;
      case K.StringLiteral: case K.NumericLiteral: case K.NoSubstitutionTemplateLiteral: case K.TrueKeyword:
      case K.FalseKeyword: case K.NullKeyword: case K.RegularExpressionLiteral: case K.TypeOfExpression:
      case K.TaggedTemplateExpression:
        return null;
      case K.TemplateExpression:
        return anyTaint(n.templateSpans.map((s) => s.expression), env, depth);
      case K.BinaryExpression: {
        const op = n.operatorToken.kind;
        if (op >= K.FirstAssignment && op <= K.LastAssignment) return taint(n.right, env, depth);
        if ([K.EqualsEqualsToken, K.EqualsEqualsEqualsToken, K.ExclamationEqualsToken, K.ExclamationEqualsEqualsToken,
          K.LessThanToken, K.GreaterThanToken, K.LessThanEqualsToken, K.GreaterThanEqualsToken, K.InstanceOfKeyword,
          K.InKeyword, K.MinusToken, K.AsteriskToken, K.SlashToken, K.PercentToken].includes(op)) return null;
        return anyTaint([n.left, n.right], env, depth);
      }
      case K.PrefixUnaryExpression: case K.PostfixUnaryExpression: case K.VoidExpression:
        return null;
      case K.ConditionalExpression:
        return anyTaint([n.whenTrue, n.whenFalse], env, depth);
      case K.AwaitExpression: case K.SpreadElement:
        return taint(n.expression, env, depth);
      case K.ArrayLiteralExpression:
        return anyTaint(Array.from(n.elements), env, depth);
      case K.ObjectLiteralExpression:
        return anyTaint(n.properties.map((p) => ts.isPropertyAssignment(p) ? p.initializer :
          ts.isShorthandPropertyAssignment(p) ? p.name : ts.isSpreadAssignment(p) ? p.expression : null), env, depth);
      case K.PropertyAccessExpression: case K.ElementAccessExpression: {
        const d = dotted(n);
        if (d && env.has(d)) return env.get(d);
        if (ts.isPropertyAccessExpression(n) && n.name.text === 'length') return null;
        const b = taint(n.expression, env, depth);
        if (!b) return null;
        const key = ts.isPropertyAccessExpression(n) ? n.name.text :
          (ts.isStringLiteralLike(n.argumentExpression) ? n.argumentExpression.text : null);
        if (key && b.safe && b.safe.has(key)) return null;
        return { trace: b.trace, safe: null };
      }
      case K.CallExpression:
        return callTaint(n, env, depth);
      case K.NewExpression:
        return anyTaint(n.arguments ? Array.from(n.arguments) : [], env, depth);
      default:
        return null;
    }
  }

  function anyTaint(nodes, env, depth) {
    for (const x of nodes) {
      const t = x ? taint(x, env, depth) : null;
      if (t) return t;
    }
    return null;
  }

  function calleeFn(call) {
    const e = unwrap(call.expression);
    if (ts.isIdentifier(e) && funcs.has(e.text)) return funcs.get(e.text);
    if (ts.isPropertyAccessExpression(e) && e.expression.kind === K.ThisKeyword && funcs.has(e.name.text)) return funcs.get(e.name.text);
    return null;
  }

  function callTaint(call, env, depth) {
    const full = resolve(call.expression) || '';
    const last = full.split('.').pop();
    if (SAN.has(last) || BOOL_METHODS.has(last) || full.startsWith('Math.')) return null;
    const fn = calleeFn(call);
    if (fn) {
      const tainted = new Map();
      fn.parameters.forEach((p, i) => {
        const a = call.arguments[i];
        const t = a ? taint(a, env, depth) : null;
        if (t) bindPattern(p.name, { trace: mergeTrace(t.trace, `passed to ${fn.name ? fn.name.getText(sf) : 'fn'}() (line ${line(call)})`), safe: null }, tainted, line(call), true);
      });
      return tainted.size ? analyzeFn(fn, tainted, depth + 1) : null;
    }
    const e = unwrap(call.expression);
    const recv = ts.isPropertyAccessExpression(e) ? taint(e.expression, env, depth) : null;
    return recv || anyTaint(Array.from(call.arguments), env, depth);
  }

  function bindPattern(name, t, env, ln, raw) {
    if (ts.isIdentifier(name)) {
      env.set(name.text, t ? { trace: raw ? t.trace : mergeTrace(t.trace, `\`${name.text}\` (line ${ln})`), safe: t.safe || null } : null);
    } else if (ts.isObjectBindingPattern(name)) {
      for (const el of name.elements) {
        const key = el.propertyName ? (el.propertyName.text || null) : (ts.isIdentifier(el.name) ? el.name.text : null);
        const clean = !t || (t.safe && key && t.safe.has(key));
        bindPattern(el.name, clean ? null : { trace: t.trace, safe: null }, env, ln, raw);
      }
    } else if (ts.isArrayBindingPattern(name)) {
      for (const el of name.elements) if (ts.isBindingElement(el)) bindPattern(el.name, t ? { trace: t.trace, safe: null } : null, env, ln, raw);
    }
  }

  // ------------------------------------------------------------- analysis
  function analyzeFn(fn, taintedEnv, depth) {
    const key = (fn.name ? fn.name.getText(sf) : '<anon>') + ':' + [...taintedEnv.keys()].sort().join(',');
    if (summaries.has(key)) return summaries.get(key);
    if (depth > MAX_DEPTH || stack.includes(key)) return null;
    stack.push(key);
    const env = new Map(taintedEnv);
    const ret = { v: null };
    if (fn.body && ts.isBlock(fn.body)) runStmts(fn.body.statements, env, depth, ret);
    else if (fn.body) { scan(fn.body, env, depth); ret.v = taint(fn.body, env, depth); }
    stack.pop();
    summaries.set(key, ret.v);
    return ret.v;
  }

  const terminates = (s) => {
    if (!s) return false;
    if (ts.isBlock(s)) return terminates(s.statements[s.statements.length - 1]);
    if (ts.isReturnStatement(s) || ts.isThrowStatement(s) || ts.isContinueStatement(s) || ts.isBreakStatement(s)) return true;
    return ts.isExpressionStatement(s) && /^process\.exit\(/.test(s.expression.getText(sf));
  };

  function guardKeys(test) {
    const keys = new Set();
    (function walk(n) {
      const d = ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n) ? dotted(n) : null;
      if (d) keys.add(d);
      if (ts.isIdentifier(n)) keys.add(n.text);
      ts.forEachChild(n, walk);
    })(test);
    return keys;
  }

  function guard(test) {
    test = unwrap(test);
    if (ts.isPrefixUnaryExpression(test) && test.operator === K.ExclamationToken) {
      const g = guard(test.operand);
      return g ? { keys: g.keys, positive: !g.positive } : null;
    }
    if (ts.isCallExpression(test) && ts.isPropertyAccessExpression(test.expression) &&
      ['includes', 'has', 'startsWith', 'test', 'match', 'isAbsolute'].includes(test.expression.name.text)) return { keys: guardKeys(test), positive: true };
    if (ts.isBinaryExpression(test)) {
      const op = test.operatorToken.kind;
      if (op === K.InKeyword) return { keys: guardKeys(test), positive: true };
      const lit = (x) => ts.isStringLiteralLike(unwrap(x));
      if ((op === K.EqualsEqualsEqualsToken || op === K.EqualsEqualsToken) && (lit(test.left) || lit(test.right))) return { keys: guardKeys(test), positive: true };
      if ((op === K.ExclamationEqualsEqualsToken || op === K.ExclamationEqualsToken) && (lit(test.left) || lit(test.right))) return { keys: guardKeys(test), positive: false };
      if (op === K.AmpersandAmpersandToken || op === K.BarBarToken) {
        const a = guard(test.left), b = guard(test.right);
        if (a && b && a.positive === b.positive) return { keys: new Set([...a.keys, ...b.keys]), positive: a.positive };
      }
    }
    return null;
  }

  function ownExprs(s) {
    if (ts.isVariableStatement(s)) return s.declarationList.declarations.map((d) => d.initializer).filter(Boolean);
    if (ts.isExpressionStatement(s) || ts.isReturnStatement(s) || ts.isThrowStatement(s)) return s.expression ? [s.expression] : [];
    if (ts.isIfStatement(s) || ts.isWhileStatement(s) || ts.isDoStatement(s) || ts.isSwitchStatement(s)) return [s.expression];
    if (ts.isForOfStatement(s) || ts.isForInStatement(s)) return [s.expression];
    if (ts.isForStatement(s)) return [s.initializer && !ts.isVariableDeclarationList(s.initializer) ? s.initializer : null, s.condition, s.incrementor].filter(Boolean);
    return [];
  }

  function runStmts(list, env, depth, ret) {
    for (const s of list) runStmt(s, env, depth, ret);
  }

  function replaceEnv(env, next) {
    env.clear();
    for (const [k, v] of next) env.set(k, v);
  }

  function runStmt(s, env, depth, ret) {
    for (const e of ownExprs(s)) scan(e, env, depth);

    if (ts.isVariableStatement(s)) {
      for (const d of s.declarationList.declarations) {
        bindPattern(d.name, d.initializer ? taint(d.initializer, env, depth) : null, env, line(d));
      }
    } else if (ts.isExpressionStatement(s)) {
      let e = unwrap(s.expression);
      if (e.kind === K.AwaitExpression) e = unwrap(e.expression);
      if (ts.isCallExpression(e) && VALIDATOR.test((resolve(e.expression) || '').split('.').pop())) {
        // `assertPermitted(target)` as a statement: the argument is validated if execution continues
        for (const a of e.arguments) for (const k of guardKeys(a)) env.set(k, null);
      }
      if (ts.isBinaryExpression(e) && e.operatorToken.kind >= K.FirstAssignment && e.operatorToken.kind <= K.LastAssignment) {
        let t = taint(e.right, env, depth);
        if (e.operatorToken.kind !== K.EqualsToken) t = t || taint(e.left, env, depth);
        const left = unwrap(e.left);
        if (ts.isIdentifier(left)) bindPattern(left, t, env, line(e));
        else {
          const d = dotted(left);
          if (d) env.set(d, t ? { trace: mergeTrace(t.trace, `\`${d}\` (line ${line(e)})`), safe: null } : null);
          let base = left;
          while (base && (ts.isPropertyAccessExpression(base) || ts.isElementAccessExpression(base))) base = unwrap(base.expression);
          if (t && base && ts.isIdentifier(base) && !env.get(base.text)) env.set(base.text, { trace: t.trace, safe: null });
        }
      }
    } else if (ts.isReturnStatement(s)) {
      if (s.expression && !ret.v) ret.v = taint(s.expression, env, depth);
    } else if (ts.isBlock(s)) {
      runStmts(s.statements, env, depth, ret);
    } else if (ts.isIfStatement(s)) {
      const g = guard(s.expression);
      const a = new Map(env), b = new Map(env);
      if (g && g.positive) for (const k of g.keys) a.set(k, null);
      runStmt(s.thenStatement, a, depth, ret);
      if (s.elseStatement) runStmt(s.elseStatement, b, depth, ret);
      let next;
      if (terminates(s.thenStatement)) {
        next = b;
        if (g && !g.positive) for (const k of g.keys) next.set(k, null);
      } else if (s.elseStatement && terminates(s.elseStatement)) {
        next = a;
      } else next = mergeEnvs(a, b);
      replaceEnv(env, next);
    } else if (ts.isForOfStatement(s) || ts.isForInStatement(s)) {
      if (ts.isVariableDeclarationList(s.initializer)) {
        for (const d of s.initializer.declarations) bindPattern(d.name, ts.isForOfStatement(s) ? taint(s.expression, env, depth) : null, env, line(s));
      }
      for (let i = 0; i < 2; i++) runStmt(s.statement, env, depth, ret);
    } else if (ts.isForStatement(s) || ts.isWhileStatement(s) || ts.isDoStatement(s)) {
      if (ts.isForStatement(s) && s.initializer && ts.isVariableDeclarationList(s.initializer)) {
        for (const d of s.initializer.declarations) bindPattern(d.name, d.initializer ? taint(d.initializer, env, depth) : null, env, line(s));
      }
      for (let i = 0; i < 2; i++) runStmt(s.statement, env, depth, ret);
    } else if (ts.isTryStatement(s)) {
      const pre = new Map(env);
      runStmts(s.tryBlock.statements, env, depth, ret);
      let merged = env;
      if (s.catchClause) {
        const c = new Map(pre);
        runStmts(s.catchClause.block.statements, c, depth, ret);
        merged = mergeEnvs(env, c);
      }
      replaceEnv(env, merged);
      if (s.finallyBlock) runStmts(s.finallyBlock.statements, env, depth, ret);
    } else if (ts.isSwitchStatement(s)) {
      let acc = null;
      for (const c of s.caseBlock.clauses) {
        const e = new Map(env);
        if (ts.isCaseClause(c) && ts.isStringLiteralLike(unwrap(c.expression))) for (const k of guardKeys(s.expression)) e.set(k, null);
        runStmts(c.statements, e, depth, ret);
        acc = acc ? mergeEnvs(acc, e) : e;
      }
      if (acc) replaceEnv(env, mergeEnvs(env, acc));
    } else if (ts.isLabeledStatement(s)) {
      runStmt(s.statement, env, depth, ret);
    }
  }

  // expression scanning: find sinks and analyse same-file callees
  function scan(n, env, depth) {
    if (!n) return;
    if (isFn(n)) { scanFn(n, env, depth, null); return; }
    if (ts.isCallExpression(n) || ts.isNewExpression(n)) {
      sinkCheck(n, env, depth);
      if (ts.isCallExpression(n) && calleeFn(n)) callTaint(n, env, depth);
      const e = ts.isCallExpression(n) ? unwrap(n.expression) : null;
      const rt = e && ts.isPropertyAccessExpression(e) ? taint(e.expression, env, depth) : null;
      scan(n.expression, env, depth);
      for (const a of (n.arguments || [])) {
        const f = unwrap(a);
        if (isFn(f)) scanFn(f, env, depth, rt); else scan(a, env, depth);
      }
      return;
    }
    ts.forEachChild(n, (c) => scan(c, env, depth));
  }

  function scanFn(f, env, depth, bindTaint) {
    const e2 = new Map(env);
    f.parameters.forEach((p, i) => bindPattern(p.name, i === 0 ? bindTaint : null, e2, line(f), true));
    if (!f.body) return;
    if (ts.isBlock(f.body)) runStmts(f.body.statements, e2, depth, { v: null });
    else scan(f.body, e2, depth);
  }

  // ----------------------------------------------------------------- sinks
  function emit(rule, title, severity, node, t, what, owasp) {
    const ln = line(node);
    const k = rule + ':' + ln;
    if (findings.has(k)) return;
    findings.set(k, {
      file: rel, rule, title, severity, line: ln, trace: t.trace, what, owasp,
      sink: ((resolve(node.expression) || 'call').replace('?.', '.')) + `() at line ${ln}`,
    });
  }

  function hasShellOption(call) {
    return Array.from(call.arguments).some((a) => {
      a = unwrap(a);
      return ts.isObjectLiteralExpression(a) && a.properties.some((p) => ts.isPropertyAssignment(p) && p.name.getText(sf) === 'shell' && p.initializer.kind !== K.FalseKeyword);
    });
  }

  function urlHeadFixed(n) {
    n = unwrap(n);
    let head = '';
    if (ts.isTemplateExpression(n)) head = n.head.text;
    else if (ts.isBinaryExpression(n) && n.operatorToken.kind === K.PlusToken) {
      let l = n; while (ts.isBinaryExpression(l)) l = unwrap(l.left);
      if (ts.isStringLiteralLike(l)) head = l.text;
    }
    return /^https?:\/\/[^/?#]+[/?#]/.test(head);
  }

  function sinkCheck(call, env, depth) {
    const full = resolve(call.expression) || '';
    const last = full.split('.').pop();
    const mod = full.slice(0, Math.max(0, full.length - last.length - 1));
    const args = Array.from(call.arguments || []);
    const t0 = args[0] ? taint(args[0], env, depth) : null;

    if (SHELL_FUNCS.has(full) && t0) return emit('MCPG-FLOW-001', 'Tool input reaches a shell command', 'critical', call, t0, 'command execution', 'LLM06');
    if (FILE_FUNCS.has(full)) {
      const shell = hasShellOption(call);
      const rest = anyTaint(args.slice(1).flatMap((a) => (ts.isArrayLiteralExpression(unwrap(a)) ? Array.from(unwrap(a).elements) : [a])), env, depth);
      if (t0) return emit('MCPG-FLOW-001', shell ? 'Tool input reaches a shell command' : 'Tool input chooses the executable', shell ? 'critical' : 'high', call, t0, 'command execution', 'LLM06');
      if (rest) return emit('MCPG-FLOW-001', shell ? 'Tool input reaches a shell command' : 'Tool input reaches command arguments', shell ? 'critical' : 'medium', call, rest, shell ? 'command execution' : 'arguments of an executed command (argument injection)', 'LLM06');
      return;
    }
    if ((full === 'eval' || full === 'Function' || full === 'vm.runInNewContext' || full === 'vm.runInThisContext' || full === 'vm.runInContext' || full === 'vm.Script') && t0) {
      return emit('MCPG-FLOW-002', 'Tool input reaches eval/new Function', 'critical', call, t0, 'dynamic code evaluation', 'LLM05');
    }
    if (FS_MODS.has(mod) && (FS_READ.has(last) || FS_WRITE.has(last))) {
      const tp = t0 || (FS_TWO_PATH.has(last) && args[1] ? taint(args[1], env, depth) : null);
      if (tp) return emit('MCPG-FLOW-004', 'Tool input chooses a file path', FS_WRITE.has(last) ? 'high' : 'medium', call, tp, FS_WRITE.has(last) ? 'a filesystem write/delete path' : 'a filesystem path (traversal)', 'LLM06');
      return;
    }
    const isHttp = full === 'fetch' || HTTP_MODS.has(full) || (HTTP_MODS.has(mod) && HTTP_METHODS.has(last));
    if (isHttp && args[0]) {
      let urlNode = unwrap(args[0]);
      if (ts.isObjectLiteralExpression(urlNode)) {
        const p = urlNode.properties.find((q) => ts.isPropertyAssignment(q) && q.name.getText(sf) === 'url');
        urlNode = p ? p.initializer : null;
      }
      const t = urlNode ? taint(urlNode, env, depth) : null;
      if (t) {
        const partial = urlHeadFixed(urlNode);
        return emit('MCPG-FLOW-005', partial ? 'Tool input in URL path/query' : 'Tool input chooses an outbound URL', partial ? 'low' : 'medium', call, t,
          partial ? 'the path/query of an outbound request (host fixed)' : 'an outbound HTTP request (SSRF / exfiltration)', 'LLM06');
      }
      return;
    }
    if (ts.isCallExpression(call) && ts.isPropertyAccessExpression(unwrap(call.expression)) && SQL_METHODS.has(last)) {
      const recv = dotted(unwrap(call.expression).expression) || '';
      if (t0 && DB_RECEIVER.test(recv)) return emit('MCPG-FLOW-006', 'Tool input reaches a SQL query string', 'high', call, t0, 'SQL text (injection) instead of bound parameters', 'LLM05');
    }
  }

  // ------------------------------------------------------------------- run
  for (const src of sources) {
    const env = new Map();
    const p0 = src.fn.parameters[0];
    if (p0) {
      if (ts.isIdentifier(p0.name)) {
        env.set(p0.name.text, { trace: [`tool '${src.name}' input`], safe: src.safe });
      } else if (ts.isObjectBindingPattern(p0.name)) {
        for (const el of p0.name.elements) {
          const key = el.propertyName ? el.propertyName.text : (ts.isIdentifier(el.name) ? el.name.text : null);
          if (src.safe && key && src.safe.has(key)) continue;
          bindPattern(el.name, { trace: [`tool '${src.name}' parameter '${key}'`], safe: null }, env, line(p0), true);
        }
      }
    }
    summaries.clear();
    analyzeFn({ parameters: [], body: src.fn.body, name: src.fn.name }, env, 0);
  }
  const covered = sources.map((src) => ({
    file: rel,
    start: line(src.fn),
    end: sf.getLineAndCharacterOfPosition(src.fn.getEnd()).line + 1,
  }));
  return { findings: Array.from(findings.values()), covered };
}

function main() {
  const input = fs.readFileSync(0, 'utf8');
  const files = JSON.parse(input || '[]');
  const out = { findings: [], covered: [] };
  for (const f of files) {
    try {
      const r = analyzeFile(f.path, f.rel);
      out.findings.push(...r.findings);
      out.covered.push(...r.covered);
    } catch (e) {
      /* a file we cannot parse must not break the scan */
    }
  }
  process.stdout.write(JSON.stringify(out));
}
main();
