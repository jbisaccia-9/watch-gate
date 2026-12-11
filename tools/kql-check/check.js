// Offline KQL check: parse + semantic analysis with Microsoft's own Kusto parser
// (@kusto/language-service-next) against the published table schemas in schemas.json.
//
// Each .kql file declares where it runs on its first line:  // env: sentinel | hunting
// The two environments get DIFFERENT symbol tables, which is how the checker catches
// lesson 5 (advanced hunting can't see SIEM watchlists): _GetWatchlist only exists in "sentinel".
//
// {{PLACEHOLDERS}} are swapped for dummy values of the right shape before parsing.
// Usage: node check.js <kql dir>                  exit 1 if ANY query has an error
//        node check.js --must-fail <dir>       exit 1 if ANY query is clean (proves the checker can fail)
require('@kusto/language-service-next/bridge.min.js');
require('@kusto/language-service-next/Kusto.Language.Bridge.min.js');
const fs = require('fs'), path = require('path');
const K = Kusto.Language, S = K.Symbols;
const schemas = JSON.parse(fs.readFileSync(path.join(__dirname, 'schemas.json'), 'utf8'));

const DUMMY = {   // shape-correct stand-ins for deploy-time values
  MONITOR_RESOURCE_GROUP: 'rg-example', DAILY_CAP_GB: '10',
  AI_IDENTITIES_B64: 'WyIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDAiXQ',
  APPROVED_COPILOT_PLUGINS_B64: 'WyIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDAiXQ',
  APPROVED_COPILOT_AGENTS_B64: 'WyIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDAiXQ',
  SENSITIVE_DRIVE_PREFIX: 'b!AAAAAAAAAAAAAAAAAAAAA', SENSITIVE_PLACE_LABEL: 'payroll',
  APPROVED_READER_IDS: '00000000-0000-0000-0000-000000000000',
};

function globals(env) {
  const members = [];
  for (const [name, t] of Object.entries(schemas[env])) {
    members.push(S.TableSymbol.From('(' + t.schema + ')').WithName(name));
  }
  for (const [name, f] of Object.entries((schemas.functions || {})[env] || {})) {
    const params = S.Parameter.ParseList(f.params);
    members.push(new S.FunctionSymbol.$ctor11(name, '{ ' + f.returns + ' }', params.ToArray ? params.ToArray() : params));
  }
  return K.GlobalState.Default.WithDatabase(new S.DatabaseSymbol(env, members));
}
const G = { sentinel: globals('sentinel'), hunting: globals('hunting') };

const mustFail = process.argv[2] === '--must-fail';
const dir = process.argv[mustFail ? 3 : 2];
let failures = 0;
for (const f of fs.readdirSync(dir).filter(n => n.endsWith('.kql')).sort()) {
  const raw = fs.readFileSync(path.join(dir, f), 'utf8');
  const m = raw.match(/^\/\/\s*env:\s*(sentinel|hunting)/);
  if (!m) { console.log(`FAIL  ${f}: first line must be "// env: sentinel" or "// env: hunting"`); failures++; continue; }
  const text = raw.replace(/\{\{([A-Z0-9_]+)\}\}/g, (_, k) => {
    if (!(k in DUMMY)) throw new Error(`${f}: no dummy value for {{${k}}}`);
    return DUMMY[k];
  });
  const diags = K.KustoCode.ParseAndAnalyze(text, G[m[1]]).GetDiagnostics();
  const errs = [];
  for (let i = 0; i < diags.Count; i++) {
    const d = diags.getItem(i);
    if (String(d.Severity) === 'Error') errs.push(`    ${d.Message}  [at "${text.substr(d.Start, Math.min(d.Length, 40))}"]`);
  }
  if (mustFail) {
    console.log(`${errs.length ? 'caught' : 'MISSED'}  ${f}${errs.length ? ': ' + errs[0].trim() : ''}`);
    failures += errs.length ? 0 : 1;
    continue;
  }
  console.log(`${errs.length ? 'FAIL' : 'ok  '}  ${m[1].padEnd(8)} ${f}`);
  errs.forEach(e => console.log(e));
  failures += errs.length ? 1 : 0;
}
const total = fs.readdirSync(dir).filter(n => n.endsWith('.kql')).length;
console.log(mustFail ? `\n${total - failures}/${total} broken queries caught` : `\n${total - failures}/${total} queries parse and resolve against the published schemas`);
process.exit(failures ? 1 : 0);
