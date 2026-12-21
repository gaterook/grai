/**
 * GRAI shared connection-form helpers, discovery pickers, and JSON Schema validators.
 *
 * Zero external dependencies, zero innerHTML, strict-CSP safe.
 * Exposed on `window.GraiFormHelpers`, ES module named exports, and CommonJS `module.exports`.
 */

const fhIsRecord = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const fhIsEmptyVal = v => v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0);

const FH_OPTIONAL_HOST_SECTIONS = new Set(['sshTunnel', 'jump']);
const FH_SECRET_STORE_SCHEME_RE = /^(?:vault|gcp-sm|aws-sm|azure-kv):\/\//i;
const FH_NON_REFERABLE_KEYS = new Set([
  'host',
  'hostname',
  'server',
  'url',
  'uri',
  'endpoint',
  'baseurl',
  'baseurls',
  'address',
  'proxy',
]);

const FH_LOOPBACK_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '::1',
  '[::1]',
  '0.0.0.0',
  'host.docker.internal',
]);

const FH_GENERIC_DNS_LABELS = new Set([
  'www', 'api', 'db', 'database', 'sql', 'pg', 'postgres', 'postgresql',
  'mysql', 'mariadb', 'mongo', 'mongodb', 'redis', 'cache', 'svc', 'service',
  'app', 'web', 'host', 'server', 'node', 'cluster', 'master', 'primary',
  'replica', 'proxy', 'gw', 'gateway', 'internal', 'local', 'localhost',
  'corp', 'lan', 'home', 'net', 'com', 'org', 'io', 'co', 'cloud',
  'rds', 'compute', 'amazonaws', 'googleusercontent', 'azurewebsites',
  'dev', 'stage', 'staging', 'prod', 'production',
]);

const FH_HTTP_COMPAT_TYPES = new Set([
  'http', 'mcp-server', 'prometheus', 'alertmanager', 'loki',
  'elasticsearch', 'opensearch', 'qdrant', 'weaviate', 'chroma',
  'meilisearch', 'typesense', 'influxdb', 'milvus', 'clickhouse',
  'trino', 'databricks', 'kubernetes', 'pinecone', 'algolia',
  'azure-ai-search', 's3', 'cosmosdb', 'firebase-rtdb',
]);

const FH_CONNECTOR_LABELS = Object.freeze({
  postgres: 'PostgreSQL',
  mysql: 'MySQL',
  mongodb: 'MongoDB',
  redis: 'Redis',
  clickhouse: 'ClickHouse',
  sqlserver: 'SQL Server',
  oracle: 'Oracle Database',
  neo4j: 'Neo4j',
  ssh: 'SSH',
  'ssh-logs': 'SSH Logs',
  http: 'HTTP / REST API',
  'mcp-server': 'External MCP Server',
  prometheus: 'Prometheus',
  alertmanager: 'Alertmanager',
  loki: 'Grafana Loki',
  elasticsearch: 'Elasticsearch',
  opensearch: 'OpenSearch',
  kubernetes: 'Kubernetes',
  qdrant: 'Qdrant',
  weaviate: 'Weaviate',
  chroma: 'Chroma',
  meilisearch: 'Meilisearch',
  typesense: 'Typesense',
  influxdb: 'InfluxDB',
  milvus: 'Milvus',
  trino: 'Trino',
  databricks: 'Databricks',
  'azure-ai-search': 'Azure AI Search',
  cosmosdb: 'Azure Cosmos DB',
  'firebase-rtdb': 'Firebase Realtime Database',
  s3: 'S3 Object Storage',
});

export const CONNECTION_NAME_SLUG_RE = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;

// ── JSON Pointer & Object Path Utilities ────────────────────────────────────────────────────────

export function escapeJsonPointer(seg) {
  return String(seg).replace(/~/g, '~0').replace(/\//g, '~1');
}

export function pointerOfPath(path) {
  return Array.isArray(path) ? path.map(p => `/${escapeJsonPointer(p)}`).join('') : '';
}

export function parseJsonPointer(ptr) {
  if (typeof ptr !== 'string' || !ptr.startsWith('/')) return [];
  return ptr.slice(1).split('/').map(s => s.replace(/~1/g, '/').replace(/~0/g, '~'));
}

export function getByPointer(obj, ptr) {
  if (!fhIsRecord(obj)) return undefined;
  const parts = parseJsonPointer(ptr);
  if (!parts.length) return undefined;
  let cur = obj;
  for (const seg of parts) {
    if (!fhIsRecord(cur) || !Object.hasOwn(cur, seg)) return undefined;
    cur = cur[seg];
  }
  return cur;
}

export function setByPointer(obj, ptr, value) {
  if (!fhIsRecord(obj)) return;
  const parts = parseJsonPointer(ptr);
  if (!parts.length) return;
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    const k = parts[i];
    if (!fhIsRecord(cur[k])) cur[k] = {};
    cur = cur[k];
  }
  cur[parts[parts.length - 1]] = value;
}

export function deleteByPointer(obj, ptr) {
  if (!fhIsRecord(obj)) return;
  const parts = parseJsonPointer(ptr);
  if (!parts.length) return;
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    const k = parts[i];
    if (!fhIsRecord(cur[k])) return;
    cur = cur[k];
  }
  delete cur[parts[parts.length - 1]];
}

export function valuesMapToConfig(valuesMap) {
  const out = {};
  if (valuesMap instanceof Map) {
    for (const [ptr, val] of valuesMap.entries()) {
      if (typeof ptr === 'string' && ptr.startsWith('/')) {
        setByPointer(out, ptr, Array.isArray(val) ? [...val] : val);
      }
    }
    return out;
  }
  if (fhIsRecord(valuesMap)) {
    return fhCloneDeep(valuesMap);
  }
  return out;
}

export function flattenConfigToMap(valuesMap, obj, prefix = []) {
  if (!fhIsRecord(obj) || !(valuesMap instanceof Map)) return;
  for (const [k, v] of Object.entries(obj)) {
    const nextPath = [...prefix, k];
    if (fhIsRecord(v)) {
      flattenConfigToMap(valuesMap, v, nextPath);
    } else {
      valuesMap.set(pointerOfPath(nextPath), Array.isArray(v) ? [...v] : v);
    }
  }
}

function fhCloneDeep(val) {
  if (Array.isArray(val)) return val.map(fhCloneDeep);
  if (fhIsRecord(val)) {
    const out = {};
    for (const [k, v] of Object.entries(val)) out[k] = fhCloneDeep(v);
    return out;
  }
  return val;
}

function fhClearNode(node) {
  if (!node) return;
  if (typeof node.replaceChildren === 'function') node.replaceChildren();
  else node.textContent = '';
}

function fhReadPath(obj, path) {
  let cur = obj;
  for (const seg of path) {
    if (!fhIsRecord(cur) || !Object.hasOwn(cur, seg)) return undefined;
    cur = cur[seg];
  }
  return cur;
}

function fhSafeDecode(raw) {
  if (typeof raw !== 'string') return '';
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function fhMakeSvg(doc, cls, paths) {
  const mk = tag => (typeof doc.createElementNS === 'function'
    ? doc.createElementNS('http://www.w3.org/2000/svg', tag)
    : doc.createElement(tag));
  const svg = mk('svg');
  svg.setAttribute('class', cls);
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  for (const [tag, attrs] of paths) {
    const el = mk(tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
    svg.appendChild(el);
  }
  return svg;
}

// Only wrap a value typed in this form. A stored secret has no editable input.
export function passwordControl(input, title) {
  const doc = input.ownerDocument;
  const group = doc.createElement('div');
  group.className = 'gw-input-group';
  input.setAttribute('spellcheck', 'false');
  input.setAttribute('autocapitalize', 'none');
  input.setAttribute('autocorrect', 'off');
  const button = doc.createElement('button');
  button.type = 'button';
  button.className = 'gw-input-group__addon';
  button.setAttribute('data-secret-action', 'reveal');
  button.setAttribute('aria-controls', input.id);
  button.appendChild(fhMakeSvg(doc, 'gw-icon', [
    ['path', { d: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z' }],
    ['circle', { cx: 12, cy: 12, r: 3 }],
  ]));
  button.appendChild(fhMakeSvg(doc, 'gw-icon', [
    ['path', { d: 'm3 3 18 18M9.5 5.3A11 11 0 0 1 12 5c6.5 0 10 7 10 7a18 18 0 0 1-3 4M6.5 6.5A17 17 0 0 0 2 12s3.5 7 10 7c2 0 3.8-.6 5.5-1.5M10 10a3 3 0 0 0 4 4' }],
  ]));
  const hide = () => setVisible(false);
  const setVisible = visible => {
    input.type = visible ? 'text' : 'password';
    button.title = `${visible ? 'Hide' : 'Show'} ${title.toLowerCase()}`;
    button.setAttribute('aria-label', button.title);
    button.setAttribute('aria-pressed', String(visible));
    for (const event of ['blur', 'pagehide']) {
      if (visible) doc.defaultView?.addEventListener(event, hide);
      else doc.defaultView?.removeEventListener(event, hide);
    }
  };
  hide();
  button.addEventListener('mousedown', ev => ev.preventDefault());
  button.addEventListener('click', () => {
    button.focus({ preventScroll: true });
    setVisible(input.type === 'password');
  });
  group.addEventListener('focusout', ev => {
    if (ev.relatedTarget !== input && ev.relatedTarget !== button) hide();
  });
  group.addEventListener('keydown', ev => {
    if (ev.key === 'Escape') hide();
  });
  group.appendChild(input);
  group.appendChild(button);
  return group;
}

// ── Shared Schema Resolution & Compiler ─────────────────────────────────────────────────────────

function fhResolveLocalRef(root, ref) {
  if (!fhIsRecord(root) || typeof ref !== 'string' || !ref.startsWith('#/')) return null;
  let cur = root;
  for (const rawPart of ref.slice(2).split('/')) {
    const part = rawPart.replace(/~1/g, '/').replace(/~0/g, '~');
    if (!fhIsRecord(cur) || !Object.hasOwn(cur, part)) return null;
    cur = cur[part];
  }
  return fhIsRecord(cur) ? cur : null;
}

function fhMergePropertySchemas(base, overlay) {
  if (!fhIsRecord(base)) return fhIsRecord(overlay) ? { ...overlay } : overlay;
  if (!fhIsRecord(overlay)) return { ...base };
  const merged = { ...base, ...overlay };
  if (fhIsRecord(base.properties) || fhIsRecord(overlay.properties)) {
    const props = {};
    if (fhIsRecord(base.properties)) {
      for (const [k, v] of Object.entries(base.properties)) props[k] = v;
    }
    if (fhIsRecord(overlay.properties)) {
      for (const [k, v] of Object.entries(overlay.properties)) {
        if (v === false) {
          props[k] = false;
        } else {
          props[k] = fhIsRecord(props[k]) && fhIsRecord(v) ? fhMergePropertySchemas(props[k], v) : v;
        }
      }
    }
    merged.properties = props;
  }
  if (Array.isArray(base.required) || Array.isArray(overlay.required)) {
    merged.required = [...new Set([
      ...(Array.isArray(base.required) ? base.required : []),
      ...(Array.isArray(overlay.required) ? overlay.required : []),
    ])];
  }
  if (Array.isArray(base.allOf) || Array.isArray(overlay.allOf)) {
    merged.allOf = [
      ...(Array.isArray(base.allOf) ? base.allOf : []),
      ...(Array.isArray(overlay.allOf) ? overlay.allOf : []),
    ];
  }
  delete merged.$ref;
  return merged;
}

function fhResolveNodeWithRef(node, root, visitedRefs) {
  if (!fhIsRecord(node)) return node;
  const ref = typeof node.$ref === 'string' ? node.$ref : null;
  if (!ref || !ref.startsWith('#/') || visitedRefs.has(ref)) return node;
  const target = fhResolveLocalRef(root, ref);
  if (!target) return node;
  const nextVisited = new Set(visitedRefs);
  nextVisited.add(ref);
  return fhMergePropertySchemas(fhResolveNodeWithRef(target, root, nextVisited), node);
}

function fhBuildEffectiveObject(node, path, env, rootValuesObj) {
  const cur = fhReadPath(rootValuesObj, path);
  const obj = fhIsRecord(cur) ? { ...cur } : {};
  if (fhIsRecord(node?.properties)) {
    for (const [k, prop] of Object.entries(node.properties)) {
      if (!fhIsRecord(prop)) continue;
      if (obj[k] === undefined) {
        const envDef = fhIsRecord(prop['x-env-default']) && Object.hasOwn(prop['x-env-default'], env)
          ? prop['x-env-default'][env]
          : undefined;
        if (envDef !== undefined) obj[k] = envDef;
        else if (prop.default !== undefined) obj[k] = prop.default;
      }
    }
  }
  return obj;
}

function fhEvaluateCondition(cond, obj) {
  if (!fhIsRecord(cond)) return true;
  const target = fhIsRecord(obj) ? obj : {};
  if (Array.isArray(cond.required)) {
    for (const reqKey of cond.required) {
      if (!Object.hasOwn(target, reqKey) || fhIsEmptyVal(target[reqKey])) return false;
    }
  }
  if (fhIsRecord(cond.properties)) {
    for (const [k, subCond] of Object.entries(cond.properties)) {
      if (!fhIsRecord(subCond)) continue;
      const val = target[k];
      if (Object.hasOwn(subCond, 'const') && val !== subCond.const) return false;
      if (Array.isArray(subCond.enum) && !subCond.enum.includes(val)) return false;
      if (typeof subCond.minLength === 'number' && (typeof val !== 'string' || val.trim().length < subCond.minLength)) return false;
      if (typeof subCond.minItems === 'number' && (!Array.isArray(val) || val.length < subCond.minItems)) return false;
      if (subCond.type === 'string' && val !== undefined && typeof val !== 'string') return false;
      if (subCond.type === 'array' && val !== undefined && !Array.isArray(val)) return false;
      if ((fhIsRecord(subCond.properties) || Array.isArray(subCond.required)) && (!fhIsRecord(val) || !fhEvaluateCondition(subCond, val))) return false;
    }
  }
  if (Array.isArray(cond.anyOf) && !cond.anyOf.some(sub => fhEvaluateCondition(sub, target))) return false;
  if (Array.isArray(cond.allOf) && !cond.allOf.every(sub => fhEvaluateCondition(sub, target))) return false;
  if (fhIsRecord(cond.not) && fhEvaluateCondition(cond.not, target)) return false;
  return true;
}

function fhResolveEffectiveObjectNode(rawNode, root, path, env, rootValuesObj, visitedRefs) {
  const effective = fhResolveNodeWithRef(rawNode, root, visitedRefs);
  if (!fhIsRecord(effective)) return effective;
  const allOfList = Array.isArray(effective.allOf) ? effective.allOf : [];
  const hasDirectIf = fhIsRecord(effective.if);
  if (allOfList.length === 0 && !hasDirectIf) return effective;

  const evalObj = fhBuildEffectiveObject(effective, path, env, rootValuesObj);
  let merged = { ...effective };
  delete merged.allOf;
  delete merged.if;
  delete merged.then;
  delete merged.else;

  if (hasDirectIf) {
    const branch = fhEvaluateCondition(effective.if, evalObj) ? effective.then : effective.else;
    if (fhIsRecord(branch)) {
      const resolvedBranch = fhResolveEffectiveObjectNode(branch, root, path, env, rootValuesObj, visitedRefs);
      merged = fhMergePropertySchemas(merged, resolvedBranch);
    }
  }

  for (const rawItem of allOfList) {
    const item = fhResolveNodeWithRef(rawItem, root, visitedRefs);
    if (!fhIsRecord(item)) continue;
    if (fhIsRecord(item.if)) {
      const branch = fhEvaluateCondition(item.if, evalObj) ? item.then : item.else;
      if (fhIsRecord(branch)) {
        const resolvedBranch = fhResolveEffectiveObjectNode(branch, root, path, env, rootValuesObj, visitedRefs);
        merged = fhMergePropertySchemas(merged, resolvedBranch);
      }
    } else {
      const resolvedItem = fhResolveEffectiveObjectNode(item, root, path, env, rootValuesObj, visitedRefs);
      merged = fhMergePropertySchemas(merged, resolvedItem);
    }
  }
  return merged;
}

export function isSchemaSecretField(prop, pointer, declaredSecretPointers) {
  if (!fhIsRecord(prop)) return false;
  if (prop['x-gateway-secret'] === 'login') return false;
  if (prop.type === 'object' && (fhIsRecord(prop.properties) || typeof prop.$ref === 'string' || Array.isArray(prop.allOf))) {
    return false;
  }
  if (prop.writeOnly === true) return true;
  if (prop['x-secret'] === true) return true;
  if (prop['x-gateway-secret'] !== undefined && prop['x-gateway-secret'] !== false) return true;
  if (prop['x-gateway-credential'] !== undefined && prop['x-gateway-credential'] !== false) return true;
  if (prop.format === 'password') return true;
  if (declaredSecretPointers && declaredSecretPointers.has(pointer)) return true;
  return false;
}

export function getDiscoveryOwnedPointers(schema) {
  const owned = new Set();
  if (!fhIsRecord(schema)) return owned;
  const dbSel = schema['x-database-selection'];
  if (fhIsRecord(dbSel)) {
    if (typeof dbSel.path === 'string' && dbSel.path.startsWith('/')) owned.add(dbSel.path);
    if (typeof dbSel.legacyPath === 'string' && dbSel.legacyPath.startsWith('/')) owned.add(dbSel.legacyPath);
  }
  const projSel = schema['x-project-selection'];
  if (fhIsRecord(projSel) && typeof projSel.path === 'string' && projSel.path.startsWith('/')) {
    owned.add(projSel.path);
  }
  const fileSel = schema['x-file-selection'];
  if (fhIsRecord(fileSel)) {
    if (typeof fileSel.rootPath === 'string' && fileSel.rootPath.startsWith('/')) owned.add(fileSel.rootPath);
    if (typeof fileSel.path === 'string' && fileSel.path.startsWith('/')) owned.add(fileSel.path);
  }
  return owned;
}

// Optional SSH sections are conditional schemas. Keep the host and its port
// together even before the host activates the remaining sign-in fields.
const FH_SSH_START = ['host', 'port', 'username', 'credentials/method'];
const FH_SSH_LOGIN = ['credentials/privateKeyPath', 'credentials/privateKey', 'credentials/password', 'credentials/vault/store'];

function fhSshPosition(field) {
  const key = field.path.slice(1).join('/');
  const index = FH_SSH_START.indexOf(key);
  if (index >= 0) return index;
  if (FH_SSH_LOGIN.includes(key) || (field.required && key.startsWith('credentials/'))) return 4;
  return 5;
}

// Shared by the wizard and connection editor. Collapsing Advanced only affects
// presentation. The original controls still own values, errors and validation.
export function renderSshFields(container, fields, render, errors) {
  const doc = container.ownerDocument;
  const parts = [];
  const groups = new Map();
  for (const field of fields) {
    const key = field.optionalSectionRoot;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(field);
  }
  for (const [key, group] of groups) {
    const address = doc.createElement('div');
    address.className = 'grai-ssh-address';
    const advanced = doc.createElement('details');
    advanced.className = 'grai-ssh-advanced';
    advanced.setAttribute('data-ssh-advanced', key);
    const summary = doc.createElement('summary');
    summary.textContent = 'Advanced settings';
    advanced.appendChild(summary);
    const content = doc.createElement('div');
    content.className = 'gw-stack';
    advanced.appendChild(content);
    const previous = doc.querySelector('details[data-ssh-advanced="' + key + '"]');
    advanced.open = Boolean(previous?.open);
    parts.push(address);
    for (const field of group) {
      const position = fhSshPosition(field);
      if (position < 2) {
        address.appendChild(render({ ...field, description: '' }));
      } else if (position < 5) {
        parts.push(render(field));
      } else {
        if (errors[field.pointer]) advanced.open = true;
        content.appendChild(render(field));
      }
    }
    if (content.childElementCount) parts.push(advanced);
  }
  container.replaceChildren(...parts);
}

export function revealSshErrors(scope, errors) {
  for (const panel of scope.querySelectorAll('details[data-ssh-advanced]')) {
    for (const node of panel.querySelectorAll('[data-field-error-for]')) {
      if (errors[node.getAttribute('data-field-error-for')]) {
        panel.open = true;
        break;
      }
    }
  }
}

// A browser file input cannot provide an absolute path. Ask the signed-in
// local daemon to show its native dialog. Never read the private key in JS.
export function appendPathInput(wrap, input, field, transport) {
  if (field.filePicker !== 'ssh-private-key' || field.readOnly || transport.mode !== 'loopback') {
    wrap.appendChild(input);
    return;
  }
  const doc = wrap.ownerDocument;
  const row = doc.createElement('div');
  row.className = 'grai-ssh-key';
  input.spellcheck = false;
  input.autocomplete = 'off';
  row.appendChild(input);
  const choose = doc.createElement('button');
  choose.type = 'button';
  choose.className = 'gw-btn';
  choose.textContent = 'Choose file';
  choose.setAttribute('data-pick-ssh-key', field.pointer);
  row.appendChild(choose);
  wrap.appendChild(row);
  const message = doc.createElement('p');
  message.className = 'gw-field__error';
  message.setAttribute('role', 'alert');
  message.hidden = true;
  wrap.appendChild(message);
  input.addEventListener('input', () => { message.hidden = true; });
  choose.addEventListener('click', async () => {
    if (choose.disabled) return;
    const before = input.value;
    choose.disabled = true;
    choose.setAttribute('aria-busy', 'true');
    message.hidden = true;
    try {
      const result = await transport.requestHttp('POST', '/api/connections/pick-ssh-key', {}, {}, 130000);
      // Ignore late results after a method change, navigation or manual edit.
      if (!result?.path || typeof result.path !== 'string' || input.value !== before ||
          doc.querySelector('[data-field-pointer="' + field.pointer + '"]') !== input) return;
      input.value = result.path;
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.focus();
    } catch (error) {
      message.textContent = error.status === 409 ? 'A file picker is already open. Finish choosing a file there.'
        : 'Could not open the file picker. Enter the path to the key file manually.';
      message.hidden = false;
    } finally {
      choose.disabled = false;
      choose.removeAttribute('aria-busy');
    }
  });
}

// Connector schemas often arrive alphabetized. Keep sibling login fields in
// sign-in order for rendering, keyboard navigation and first-error focus.
function fhFormPropertyEntries(properties) {
  const entries = Object.entries(properties);
  const user = entries.findIndex(([key]) => key === 'user' || key === 'username');
  if (user < 0) return entries;
  // Some Basic auth schemas use "secret" for the password.
  const password = entries.findIndex(([key]) => key === 'password' || key === 'secret');
  if (password >= 0 && password < user) {
    const [entry] = entries.splice(password, 1);
    entries.splice(user, 0, entry);
  }
  return entries;
}

const FH_MYSQL_SSL = '/connection/sslMode';
const FH_MYSQL_KEY = '/advanced/allowPublicKeyRetrieval';
const FH_MYSQL_CONFLICT = 'With public key retrieval off, even Auto requires TLS. Choose a TLS mode or enable “Allow public key retrieval” only for a trusted server on localhost or over SSH.';

function fhMysqlConflict(values) {
  return fhReadFieldValue(values, FH_MYSQL_SSL) === 'disable' && fhReadFieldValue(values, FH_MYSQL_KEY) === false;
}

export function clearMysqlConflict(pointer, errors, clearField, showError) {
  if ((pointer === FH_MYSQL_KEY || pointer === FH_MYSQL_SSL) && errors[FH_MYSQL_SSL] === FH_MYSQL_CONFLICT) {
    clearField(FH_MYSQL_SSL);
    if (!Object.keys(errors).length) showError('');
  }
}

export function compileFormSchemaFields(schema, env = 'dev', secretFields = [], currentValues = null) {
  const normEnv = String(env || 'dev').toLowerCase();
  const secretSet = new Set(Array.isArray(secretFields) ? secretFields.map(f => (fhIsRecord(f) ? f.pointer : f)) : []);
  const rootValuesObj = valuesMapToConfig(currentValues);
  const fields = [];

  function walk(rawNode, path, sectionInfo, inheritedAdvanced, depth, visitedRefs, optionalSectionRoot) {
    if (!fhIsRecord(rawNode) || depth > 24) return;
    const node = fhResolveEffectiveObjectNode(rawNode, schema, path, normEnv, rootValuesObj, visitedRefs);
    if (!fhIsRecord(node) || !fhIsRecord(node.properties)) return;

    const reqSet = new Set(Array.isArray(node.required) ? node.required : []);
    let properties = node.properties;
    if (optionalSectionRoot && path.length === 1 && !properties.port && Array.isArray(rawNode.allOf)) {
      const port = rawNode.allOf.find(branch => branch?.if?.properties?.host && branch.then?.properties?.port)?.then.properties.port;
      if (fhIsRecord(port)) properties = { ...properties, port };
    }
    for (const [key, rawProp] of fhFormPropertyEntries(properties)) {
      if (!fhIsRecord(rawProp)) continue;
      const nextPath = [...path, key];
      const pointer = pointerOfPath(nextPath);
      const nextVisited = new Set(visitedRefs);
      if (typeof rawProp.$ref === 'string' && rawProp.$ref.startsWith('#/') && nextVisited.has(rawProp.$ref)) continue;

      const prop = fhResolveEffectiveObjectNode(rawProp, schema, nextPath, normEnv, rootValuesObj, nextVisited);
      if (!fhIsRecord(prop)) continue;

      const advanced = inheritedAdvanced || prop['x-advanced'] === true || prop['x-section'] === '/advanced';
      const isObj = (prop.type === 'object' || fhIsRecord(prop.properties)) && !isSchemaSecretField(prop, pointer, secretSet);
      if (isObj && fhIsRecord(prop.properties)) {
        const isTopOptionalHost = path.length === 0 && FH_OPTIONAL_HOST_SECTIONS.has(key) && !reqSet.has(key);
        const nextOptionalRoot = optionalSectionRoot || (isTopOptionalHost ? key : null);
        const isCollapsed = sectionInfo?.collapsed || prop['x-collapsed'] === true;
        const nextSection = path.length === 0
          ? {
            key,
            title: prop.title || key,
            description: typeof prop.description === 'string' ? prop.description : '',
            collapsed: prop['x-collapsed'] === true,
          }
          : (sectionInfo || {
            key,
            title: prop.title || key,
            description: typeof prop.description === 'string' ? prop.description : '',
            collapsed: isCollapsed,
          });
        const start = fields.length;
        walk(
          rawProp,
          nextPath,
          nextSection,
          advanced && !isTopOptionalHost,
          depth + 1,
          nextVisited,
          nextOptionalRoot,
        );
        if (isTopOptionalHost) {
          // Validation follows the visual order even if the schema was alphabetized.
          const section = fields.splice(start);
          fields.push(...section.sort((a, b) => fhSshPosition(a) - fhSshPosition(b)));
        }
        continue;
      }

      const secret = isSchemaSecretField(prop, pointer, secretSet);
      const envDefaults = fhIsRecord(prop['x-env-default']) ? prop['x-env-default'] : null;
      const defaultValue = envDefaults && Object.hasOwn(envDefaults, normEnv) ? envDefaults[normEnv] : prop.default;
      const enumTitles = Array.isArray(prop['x-enumTitles']) ? prop['x-enumTitles'] : null;
      const forbiddenEnvValuesMap = fhIsRecord(prop['x-forbidden-env-values']) ? prop['x-forbidden-env-values'] : null;
      const forbiddenValuesForEnv = forbiddenEnvValuesMap && Array.isArray(forbiddenEnvValuesMap[normEnv])
        ? forbiddenEnvValuesMap[normEnv]
        : [];
      const enumOptions = Array.isArray(prop.enum)
        ? prop.enum.map((v, idx) => ({
          value: v,
          label: (enumTitles && typeof enumTitles[idx] === 'string' && enumTitles[idx]) ? enumTitles[idx] : String(v),
          forbidden: forbiddenValuesForEnv.includes(v),
        }))
        : Array.isArray(prop.oneOf)
          ? prop.oneOf.filter(o => fhIsRecord(o) && Object.hasOwn(o, 'const')).map(o => ({
            value: o.const,
            label: o.title || String(o.const),
            forbidden: forbiddenValuesForEnv.includes(o.const),
          }))
          : [];
      const forbiddenEnvList = Array.isArray(prop['x-forbidden-env']) ? prop['x-forbidden-env'].map(e => String(e).toLowerCase()) : [];
      const forbiddenEnv = forbiddenEnvList.includes(normEnv);
      const widget = typeof prop['x-widget'] === 'string' ? prop['x-widget'] : '';
      const language = typeof prop['x-language'] === 'string' ? prop['x-language'] : '';
      const multiline = widget === 'textarea' || widget === 'code' || widget === 'json' || prop['x-gateway-secret'] === 'pem';

      let required = reqSet.has(key) || (Array.isArray(prop['x-required-env']) && prop['x-required-env'].map(e => String(e).toLowerCase()).includes(normEnv));
      if (optionalSectionRoot && nextPath.length === 2 && nextPath[0] === optionalSectionRoot && key === 'host') {
        required = false;
      }

      let placeholder = typeof prop.placeholder === 'string' ? prop.placeholder : '';
      if (!placeholder && prop['x-file-picker'] === 'ssh-private-key') {
        placeholder = '~/.ssh/id_ed25519';
      } else if (!placeholder && Array.isArray(prop.examples) && prop.examples.length > 0 && typeof prop.examples[0] === 'string') {
        placeholder = prop.examples[0];
      }

      let fieldType;
      if (enumOptions.length > 0) {
        // Multi-type enums like Redis/MongoDB `type: ["boolean", "string"], enum: ["auto", false, true]`
        // MUST render as dropdown selects, never a plain checkbox.
        fieldType = 'string';
      } else if (Array.isArray(prop.type)) {
        fieldType = prop.type.find(t => t !== 'null') || 'string';
      } else {
        fieldType = prop.type || 'string';
      }

      const effectiveSection = advanced && !optionalSectionRoot
        ? { key: 'advanced', title: 'Advanced', description: '', collapsed: true }
        : (sectionInfo || { key: 'configuration', title: 'Configuration', description: '', collapsed: false });

      fields.push({
        key,
        path: nextPath,
        pointer,
        sectionKey: effectiveSection.key,
        section: effectiveSection.title,
        sectionDescription: effectiveSection.description || '',
        sectionCollapsed: Boolean(effectiveSection.collapsed),
        optionalSectionRoot,
        title: prop.title || key,
        description: typeof prop.description === 'string' ? prop.description : '',
        placeholder,
        type: fieldType,
        required,
        advanced: advanced && !optionalSectionRoot,
        secret,
        multiline,
        readOnly: prop.readOnly === true || forbiddenEnv,
        defaultValue,
        rawDefault: prop.default,
        envDefaults,
        options: enumOptions,
        minLength: typeof prop.minLength === 'number' ? prop.minLength : null,
        maxLength: typeof prop.maxLength === 'number' ? prop.maxLength : null,
        pattern: typeof prop.pattern === 'string' ? prop.pattern : null,
        minimum: typeof prop.minimum === 'number' ? prop.minimum : null,
        maximum: typeof prop.maximum === 'number' ? prop.maximum : null,
        minItems: typeof prop.minItems === 'number' ? prop.minItems : null,
        maxItems: typeof prop.maxItems === 'number' ? prop.maxItems : null,
        uniqueItems: prop.uniqueItems === true,
        items: fhIsRecord(prop.items) ? prop.items : null,
        examples: Array.isArray(prop.examples) ? prop.examples : [],
        unit: typeof prop['x-unit'] === 'string' ? prop['x-unit'] : '',
        widget,
        language,
        filePicker: typeof prop['x-file-picker'] === 'string' ? prop['x-file-picker'] : '',
        localPath: prop['x-local-path'] === true,
        personOnly: prop['x-person-only'] === true,
        forbiddenEnv,
        forbiddenEnvList,
        forbiddenEnvValues: forbiddenEnvValuesMap,
        forbiddenValuesForEnv,
        rawProp: prop,
      });
    }
  }

  walk(schema, [], null, false, 0, new Set(), null);
  // MySQL puts TLS in connection (x-section) and key retrieval in advanced.
  // Present both in one disclosure without changing their paths or defaults.
  const key = fields.find(f => f.pointer === FH_MYSQL_KEY);
  const ssl = key && fields.find(f => f.pointer === FH_MYSQL_SSL);
  if (ssl) {
    for (const field of fields) if (field.sectionKey === 'advanced') field.advanced = true;
    const auto = ssl.options.find(o => o.value === 'auto');
    if (auto) auto.label = 'Auto (default)';
    const off = ssl.options.find(o => o.value === 'disable');
    if (off) off.label = 'Off (localhost or SSH only)';
    ssl.description = normEnv === 'dev'
      ? 'Direct remote connections require TLS. In DEV, Auto skips certificate checks unless you supply a custom CA.'
      : 'Auto requires verified TLS for direct remote connections. Locally or over SSH, it verifies certificates only with a custom CA.';
    key.description = 'If MySQL offers no TLS, Auto can connect only locally or over SSH with this enabled and no custom CA. Use only with trusted servers.';
    key.pairWithPrevious = true;
    return [ssl, key, ...fields.filter(f => f !== ssl && f !== key)];
  }
  return fields;
}

// ── A. Quick-Paste URL / DSN Parser ─────────────────────────────────────────────────────────────

function fhMapPgSslMode(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'disable') return 'disable';
  if (s === 'require') return 'require';
  if (s === 'verify-ca') return 'verify-ca';
  if (s === 'verify-full') return 'verify-full';
  if (s === 'prefer' || s === 'allow' || s === 'auto') return 'auto';
  return '';
}

function fhMapMysqlSslMode(params) {
  const raw = params.get('ssl-mode') || params.get('sslMode') || params.get('sslmode') || '';
  const up = raw.trim().toUpperCase();
  if (up === 'DISABLED' || up === 'DISABLE') return 'disable';
  if (up === 'REQUIRED' || up === 'REQUIRE') return 'require';
  if (up === 'VERIFY_CA' || up === 'VERIFY-CA') return 'verify-ca';
  if (up === 'VERIFY_IDENTITY' || up === 'VERIFY-FULL') return 'verify-full';
  if (up === 'PREFERRED' || up === 'AUTO') return 'auto';
  const useSSL = (params.get('useSSL') || params.get('ssl') || '').trim().toLowerCase();
  if (useSSL === 'false' || useSSL === '0') return 'disable';
  if (useSSL === 'true' || useSSL === '1') return 'require';
  return '';
}

function fhParseUrlSafe(normalized) {
  try {
    return new URL(normalized);
  } catch {
    return null;
  }
}

function fhStripUrlCredentials(u) {
  const copy = new URL(u.toString());
  copy.username = '';
  copy.password = '';
  return copy.toString();
}

function fhParsePort(portStr, fallbackPort) {
  if (portStr) {
    const n = Number.parseInt(portStr, 10);
    if (Number.isInteger(n) && n >= 1 && n <= 65535) return n;
  }
  return fallbackPort;
}

/**
 * Parse a pasted connection URL / DSN without EVER placing passwords inside `configPatch`.
 */
export function parseConnectionString(rawText, preferredType = '') {
  if (typeof rawText !== 'string') return { matched: false };
  const text = rawText.trim();
  if (!text || text.length > 8192 || /\s/.test(text)) return { matched: false };

  const pref = String(preferredType || '').trim().toLowerCase();
  const lower = text.toLowerCase();

  // 1. JDBC URLs
  if (lower.startsWith('jdbc:postgresql://')) {
    return fhParsePostgresUrl(text.slice(5), 'PostgreSQL (JDBC)');
  }
  if (lower.startsWith('jdbc:mysql://') || lower.startsWith('jdbc:mariadb://')) {
    const isMaria = lower.startsWith('jdbc:mariadb://');
    return fhParseMysqlUrl(text.slice(5), isMaria);
  }
  if (lower.startsWith('jdbc:sqlserver://')) {
    return fhParseJdbcSqlServer(text.slice('jdbc:sqlserver://'.length));
  }
  if (lower.startsWith('jdbc:oracle:thin:')) {
    return fhParseJdbcOracle(text.slice('jdbc:oracle:thin:'.length));
  }

  // 2. Standard database & service URL schemes
  if (lower.startsWith('postgres://') || lower.startsWith('postgresql://')) {
    return fhParsePostgresUrl(text, 'PostgreSQL');
  }
  if (lower.startsWith('mysql://') || lower.startsWith('mariadb://')) {
    return fhParseMysqlUrl(text, lower.startsWith('mariadb://'));
  }
  if (lower.startsWith('mongodb://') || lower.startsWith('mongodb+srv://')) {
    return fhParseMongoUrl(text, lower.startsWith('mongodb+srv://'));
  }
  if (lower.startsWith('redis://') || lower.startsWith('rediss://')) {
    return fhParseRedisUrl(text, lower.startsWith('rediss://'));
  }
  if (lower.startsWith('clickhouse://') || lower.startsWith('clickhouses://')) {
    return fhParseClickHouseUrl(text, lower.startsWith('clickhouses://'));
  }
  if (lower.startsWith('sqlserver://') || lower.startsWith('mssql://')) {
    return fhParseSqlServerUrl(text);
  }
  if (lower.startsWith('oracle://')) {
    return fhParseOracleUrl(text);
  }
  if (
    lower.startsWith('neo4j://')
    || lower.startsWith('neo4j+s://')
    || lower.startsWith('neo4j+ssc://')
    || lower.startsWith('bolt://')
    || lower.startsWith('bolt+s://')
    || lower.startsWith('bolt+ssc://')
  ) {
    return fhParseNeo4jUrl(text);
  }
  if (lower.startsWith('ssh://')) {
    return fhParseSshUrl(text, pref);
  }
  if (lower.startsWith('http://') || lower.startsWith('https://')) {
    return fhParseHttpUrl(text, pref);
  }

  return { matched: false };
}

function fhDatabaseCredentials(u) {
  // URLSearchParams has already decoded the query. Only userinfo is still escaped.
  return {
    user: u.username ? fhSafeDecode(u.username) : u.searchParams.get('user') || u.searchParams.get('username') || '',
    password: u.password ? fhSafeDecode(u.password) : u.searchParams.get('password') || '',
  };
}

function fhParsePostgresUrl(urlStr, label) {
  const u = fhParseUrlSafe(urlStr);
  if (!u || !u.hostname) return { matched: false };
  const host = u.hostname;
  const port = fhParsePort(u.port, 5432);
  const db = fhSafeDecode(u.pathname.replace(/^\/+/, '').split('/')[0] || '');
  const { user, password } = fhDatabaseCredentials(u);
  const sslMode = fhMapPgSslMode(u.searchParams.get('sslmode') || u.searchParams.get('sslMode'));

  const configPatch = {
    '/connection/host': host,
    '/connection/port': port,
  };
  if (db) {
    configPatch['/connection/databases'] = [db];
    configPatch['/connection/database'] = db;
  }
  if (user) {
    configPatch['/credentials/user'] = user;
  }
  if (sslMode) {
    configPatch['/connection/sslMode'] = sslMode;
    configPatch['/advanced/sslMode'] = sslMode;
  }

  const secretPatch = {};
  if (password) {
    secretPatch['/credentials/password'] = password;
  }

  const parts = [`${host}:${port}`];
  if (db) parts.push(`database ${db}`);
  if (user) parts.push(`user ${user}`);
  if (sslMode) parts.push(`SSL ${sslMode}`);
  if (password) parts.push('password routed to Credentials');

  return {
    matched: true,
    type: 'postgres',
    variant: null,
    label,
    configPatch,
    secretPatch,
    hadPassword: Boolean(password),
    summary: parts.join(' · '),
  };
}

function fhParseMysqlUrl(urlStr, isMaria) {
  const u = fhParseUrlSafe(urlStr);
  if (!u || !u.hostname) return { matched: false };
  const host = u.hostname;
  const port = fhParsePort(u.port, 3306);
  const db = fhSafeDecode(u.pathname.replace(/^\/+/, '').split('/')[0] || '');
  const { user, password } = fhDatabaseCredentials(u);
  const sslMode = fhMapMysqlSslMode(u.searchParams);

  const configPatch = {
    '/connection/host': host,
    '/connection/port': port,
  };
  if (db) {
    configPatch['/connection/databases'] = [db];
    configPatch['/connection/database'] = db;
  }
  if (user) {
    configPatch['/credentials/user'] = user;
  }
  if (sslMode) {
    configPatch['/connection/sslMode'] = sslMode;
    configPatch['/advanced/sslMode'] = sslMode;
  }

  const secretPatch = {};
  if (password) {
    secretPatch['/credentials/password'] = password;
  }

  const parts = [`${host}:${port}`];
  if (db) parts.push(`database ${db}`);
  if (user) parts.push(`user ${user}`);
  if (sslMode) parts.push(`SSL ${sslMode}`);
  if (password) parts.push('password routed to Credentials');

  return {
    matched: true,
    type: 'mysql',
    variant: isMaria ? 'mariadb' : null,
    label: isMaria ? 'MariaDB' : 'MySQL',
    configPatch,
    secretPatch,
    hadPassword: Boolean(password),
    summary: parts.join(' · '),
  };
}

function fhParseMongoUrl(urlStr, isSrv) {
  // Handle multi-host mongodb://h1:27017,h2:27017/db cleanly too.
  const schemePrefix = isSrv ? 'mongodb+srv://' : 'mongodb://';
  const rest = urlStr.slice(schemePrefix.length);
  const slashIdx = rest.indexOf('/');
  const qIdx = rest.indexOf('?');
  const authEnd = slashIdx >= 0 ? slashIdx : (qIdx >= 0 ? qIdx : rest.length);
  const authority = rest.slice(0, authEnd);
  const atIdx = authority.lastIndexOf('@');
  const hostPart = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
  const isMultiHost = hostPart.includes(',');

  let user = '';
  let password = '';
  let host = '';
  let port = 27017;
  let db = '';
  let params = new URLSearchParams();
  let cleanUri = '';

  if (isMultiHost) {
    if (!hostPart) return { matched: false };
    if (atIdx >= 0) {
      const userInfo = authority.slice(0, atIdx);
      const colonIdx = userInfo.indexOf(':');
      if (colonIdx >= 0) {
        user = fhSafeDecode(userInfo.slice(0, colonIdx));
        password = fhSafeDecode(userInfo.slice(colonIdx + 1));
      } else {
        user = fhSafeDecode(userInfo);
      }
    }
    const tail = rest.slice(authEnd);
    const tailQ = tail.indexOf('?');
    const pathPart = tailQ >= 0 ? tail.slice(0, tailQ) : tail;
    db = fhSafeDecode(pathPart.replace(/^\/+/, '').split('/')[0] || '');
    if (tailQ >= 0) params = new URLSearchParams(tail.slice(tailQ + 1));
    cleanUri = `${schemePrefix}${hostPart}${tail}`;
    host = hostPart.split(',')[0].split(':')[0];
  } else {
    const u = fhParseUrlSafe(urlStr);
    if (!u || !u.hostname) return { matched: false };
    host = u.hostname;
    port = fhParsePort(u.port, 27017);
    user = fhSafeDecode(u.username || '');
    password = fhSafeDecode(u.password || '');
    db = fhSafeDecode(u.pathname.replace(/^\/+/, '').split('/')[0] || '');
    params = u.searchParams;
    cleanUri = fhStripUrlCredentials(u);
  }

  const tlsParam = (params.get('tls') || params.get('ssl') || '').trim().toLowerCase();
  const authSource = (params.get('authSource') || '').trim();
  const useUriMode = isSrv || isMultiHost;

  const configPatch = {};
  if (useUriMode) {
    configPatch['/connection/mode'] = 'uri';
    configPatch['/connection/uri'] = cleanUri;
  } else {
    configPatch['/connection/mode'] = 'host';
    configPatch['/connection/host'] = host;
    configPatch['/connection/port'] = port;
  }
  if (db) {
    configPatch['/connection/databases'] = [db];
    configPatch['/connection/database'] = db;
  }
  if (user) {
    configPatch['/credentials/user'] = user;
  }
  if (authSource) {
    configPatch['/credentials/authSource'] = authSource;
  }
  if (tlsParam === 'true' || tlsParam === '1') {
    configPatch['/connection/tls'] = true;
  } else if (tlsParam === 'false' || tlsParam === '0') {
    configPatch['/connection/tls'] = false;
  } else if (isSrv) {
    configPatch['/connection/tls'] = true;
  }

  const secretPatch = {};
  if (password) {
    secretPatch['/credentials/password'] = password;
  }

  const parts = [useUriMode ? `${isSrv ? 'SRV ' : ''}${host}` : `${host}:${port}`];
  if (db) parts.push(`database ${db}`);
  if (user) parts.push(`user ${user}`);
  if (configPatch['/connection/tls'] === true) parts.push('TLS');
  if (password) parts.push('password routed to Credentials');

  return {
    matched: true,
    type: 'mongodb',
    variant: null,
    label: 'MongoDB',
    configPatch,
    secretPatch,
    hadPassword: Boolean(password),
    summary: parts.join(' · '),
  };
}

function fhParseRedisUrl(urlStr, isTls) {
  const u = fhParseUrlSafe(urlStr);
  if (!u || !u.hostname) return { matched: false };
  const host = u.hostname;
  const port = fhParsePort(u.port, 6379);
  const user = fhSafeDecode(u.username || '');
  const password = fhSafeDecode(u.password || '');
  const rawDb = u.pathname.replace(/^\/+/, '').split('/')[0] || '';
  const dbNum = rawDb !== '' && /^\d+$/.test(rawDb) ? Number.parseInt(rawDb, 10) : null;

  const configPatch = {
    '/connection/host': host,
    '/connection/port': port,
    '/connection/tls': Boolean(isTls),
  };
  if (dbNum !== null && dbNum >= 0 && dbNum <= 1023) {
    configPatch['/connection/database'] = dbNum;
    configPatch['/connection/db'] = dbNum;
  }
  if (user) {
    configPatch['/credentials/user'] = user;
  }

  const secretPatch = {};
  if (password) {
    secretPatch['/credentials/password'] = password;
  }

  const parts = [`${host}:${port}`];
  if (dbNum !== null) parts.push(`db ${dbNum}`);
  if (isTls) parts.push('TLS');
  if (user) parts.push(`user ${user}`);
  if (password) parts.push('password routed to Credentials');

  return {
    matched: true,
    type: 'redis',
    variant: null,
    label: 'Redis',
    configPatch,
    secretPatch,
    hadPassword: Boolean(password),
    summary: parts.join(' · '),
  };
}

function fhParseClickHouseUrl(urlStr, isSecure) {
  const u = fhParseUrlSafe(urlStr);
  if (!u || !u.hostname) return { matched: false };
  const host = u.hostname;
  const secureParam = (u.searchParams.get('secure') || u.searchParams.get('tls') || '').trim().toLowerCase();
  const tlsOn = isSecure || secureParam === 'true' || secureParam === '1';
  const port = fhParsePort(u.port, tlsOn ? 8443 : 8123);
  const db = fhSafeDecode(u.pathname.replace(/^\/+/, '').split('/')[0] || '');
  const user = fhSafeDecode(u.username || u.searchParams.get('user') || u.searchParams.get('username') || '');
  const password = fhSafeDecode(u.password || u.searchParams.get('password') || '');

  const configPatch = {
    '/host': host,
    '/port': port,
    '/options/tls': tlsOn,
  };
  if (db) {
    configPatch['/databases'] = [db];
    configPatch['/database'] = db;
  }
  if (user) {
    configPatch['/user'] = user;
  }

  const secretPatch = {};
  if (password) {
    secretPatch['/password'] = password;
  }

  const parts = [`${host}:${port}`];
  if (db) parts.push(`database ${db}`);
  if (user) parts.push(`user ${user}`);
  if (tlsOn) parts.push('TLS');
  if (password) parts.push('password routed to Credentials');

  return {
    matched: true,
    type: 'clickhouse',
    variant: null,
    label: 'ClickHouse',
    configPatch,
    secretPatch,
    hadPassword: Boolean(password),
    summary: parts.join(' · '),
  };
}

function fhParseSqlServerUrl(urlStr) {
  const u = fhParseUrlSafe(urlStr);
  if (!u || !u.hostname) return { matched: false };
  const host = u.hostname;
  const port = fhParsePort(u.port, 1433);
  const db = fhSafeDecode(
    u.pathname.replace(/^\/+/, '').split('/')[0]
    || u.searchParams.get('database')
    || u.searchParams.get('databaseName')
    || '',
  );
  const user = fhSafeDecode(u.username || u.searchParams.get('user') || u.searchParams.get('username') || '');
  const password = fhSafeDecode(u.password || u.searchParams.get('password') || '');

  const configPatch = {
    '/connection/host': host,
    '/connection/port': port,
  };
  if (db) {
    configPatch['/connection/databases'] = [db];
    configPatch['/connection/database'] = db;
  }
  if (user) {
    configPatch['/credentials/user'] = user;
  }

  const secretPatch = {};
  if (password) {
    secretPatch['/credentials/password'] = password;
  }

  const parts = [`${host}:${port}`];
  if (db) parts.push(`database ${db}`);
  if (user) parts.push(`user ${user}`);
  if (password) parts.push('password routed to Credentials');

  return {
    matched: true,
    type: 'sqlserver',
    variant: null,
    label: 'SQL Server',
    configPatch,
    secretPatch,
    hadPassword: Boolean(password),
    summary: parts.join(' · '),
  };
}

function fhParseJdbcSqlServer(tail) {
  const segs = tail.split(';');
  const hostPort = (segs[0] || '').trim();
  if (!hostPort) return { matched: false };
  const [host, portStr] = hostPort.split(':');
  if (!host) return { matched: false };
  const port = fhParsePort(portStr, 1433);
  const kv = new Map();
  for (let i = 1; i < segs.length; i++) {
    const idx = segs[i].indexOf('=');
    if (idx <= 0) continue;
    kv.set(segs[i].slice(0, idx).trim().toLowerCase(), segs[i].slice(idx + 1).trim());
  }
  const db = kv.get('databasename') || kv.get('database') || '';
  const user = kv.get('user') || kv.get('username') || '';
  const password = kv.get('password') || '';

  const configPatch = {
    '/connection/host': host,
    '/connection/port': port,
  };
  if (db) {
    configPatch['/connection/databases'] = [db];
    configPatch['/connection/database'] = db;
  }
  if (user) configPatch['/credentials/user'] = user;

  const secretPatch = {};
  if (password) secretPatch['/credentials/password'] = password;

  const parts = [`${host}:${port}`];
  if (db) parts.push(`database ${db}`);
  if (user) parts.push(`user ${user}`);
  if (password) parts.push('password routed to Credentials');

  return {
    matched: true,
    type: 'sqlserver',
    variant: null,
    label: 'SQL Server (JDBC)',
    configPatch,
    secretPatch,
    hadPassword: Boolean(password),
    summary: parts.join(' · '),
  };
}

function fhParseHttpUrl(urlStr, preferredType) {
  const u = fhParseUrlSafe(urlStr);
  if (!u || !u.hostname) return { matched: false };
  const user = fhSafeDecode(u.username || '');
  const password = fhSafeDecode(u.password || '');
  const cleanUrl = fhStripUrlCredentials(u).replace(/\/+$/, '');
  const type = FH_HTTP_COMPAT_TYPES.has(preferredType) ? preferredType : 'http';
  const label = FH_CONNECTOR_LABELS[type] || 'HTTP / REST API';

  const configPatch = {
    '/baseUrls': [cleanUrl],
    '/connection/baseUrl': cleanUrl,
    '/url': cleanUrl,
    '/connection/url': cleanUrl,
    '/endpoint': cleanUrl,
  };
  if (type === 'kubernetes') {
    configPatch['/server'] = cleanUrl;
  } else if (type === 'databricks') {
    configPatch['/host'] = cleanUrl;
  } else if (type === 'firebase-rtdb') {
    configPatch['/databaseUrl'] = cleanUrl;
  }
  if (user) {
    configPatch['/auth/username'] = user;
    configPatch['/auth/user'] = user;
    configPatch['/credentials/user'] = user;
  }

  const secretPatch = {};
  if (password) {
    secretPatch['/auth/password'] = password;
    secretPatch['/credentials/password'] = password;
  }

  const parts = [cleanUrl];
  if (user) parts.push(`user ${user}`);
  if (password) parts.push('password routed to Credentials');

  return {
    matched: true,
    type,
    variant: null,
    label,
    configPatch,
    secretPatch,
    hadPassword: Boolean(password),
    summary: parts.join(' · '),
  };
}

function fhParseOracleUrl(urlStr) {
  const u = fhParseUrlSafe(urlStr);
  if (!u || !u.hostname) return { matched: false };
  const host = u.hostname;
  const port = fhParsePort(u.port, 1521);
  const db = fhSafeDecode(u.pathname.replace(/^\/+/, '').split('/')[0] || '');
  const user = fhSafeDecode(u.username || u.searchParams.get('user') || u.searchParams.get('username') || '');
  const password = fhSafeDecode(u.password || u.searchParams.get('password') || '');

  const configPatch = {
    '/connection/host': host,
    '/connection/port': port,
  };
  if (db) configPatch['/connection/database'] = db;
  if (user) configPatch['/credentials/user'] = user;

  const secretPatch = {};
  if (password) secretPatch['/credentials/password'] = password;

  const parts = [`${host}:${port}`];
  if (db) parts.push(`service ${db}`);
  if (user) parts.push(`user ${user}`);
  if (password) parts.push('password routed to Credentials');

  return {
    matched: true,
    type: 'oracle',
    variant: null,
    label: 'Oracle Database',
    configPatch,
    secretPatch,
    hadPassword: Boolean(password),
    summary: parts.join(' · '),
  };
}

function fhParseJdbcOracle(tail) {
  const atIdx = tail.indexOf('@');
  if (atIdx < 0) return { matched: false };
  const authPart = tail.slice(0, atIdx);
  let target = tail.slice(atIdx + 1).trim();
  if (target.startsWith('//')) target = target.slice(2);
  const m = /^(\[[^\]]+\]|[^:/?]+)(?::(\d+))?(?:[/:]([^?]+))?/.exec(target);
  if (!m) return { matched: false };
  const host = m[1];
  const port = fhParsePort(m[2] || '', 1521);
  const db = fhSafeDecode(m[3] || '');
  let user = '';
  let password = '';
  if (authPart) {
    const slashIdx = authPart.indexOf('/');
    if (slashIdx >= 0) {
      user = fhSafeDecode(authPart.slice(0, slashIdx));
      password = fhSafeDecode(authPart.slice(slashIdx + 1));
    } else {
      user = fhSafeDecode(authPart);
    }
  }

  const configPatch = {
    '/connection/host': host,
    '/connection/port': port,
  };
  if (db) configPatch['/connection/database'] = db;
  if (user) configPatch['/credentials/user'] = user;

  const secretPatch = {};
  if (password) secretPatch['/credentials/password'] = password;

  const parts = [`${host}:${port}`];
  if (db) parts.push(`service ${db}`);
  if (user) parts.push(`user ${user}`);
  if (password) parts.push('password routed to Credentials');

  return {
    matched: true,
    type: 'oracle',
    variant: null,
    label: 'Oracle Database (JDBC)',
    configPatch,
    secretPatch,
    hadPassword: Boolean(password),
    summary: parts.join(' · '),
  };
}

function fhParseNeo4jUrl(urlStr) {
  const u = fhParseUrlSafe(urlStr);
  if (!u || !u.hostname) return { matched: false };
  const cleanUri = `${u.protocol}//${u.host}`;
  const db = fhSafeDecode(u.pathname.replace(/^\/+/, '').split('/')[0] || '');
  const user = fhSafeDecode(u.username || '');
  const password = fhSafeDecode(u.password || '');

  const configPatch = {
    '/uri': cleanUri,
  };
  if (db) configPatch['/database'] = db;
  if (user || password) configPatch['/authentication/method'] = 'password';
  if (user) configPatch['/authentication/user'] = user;

  const secretPatch = {};
  if (password) secretPatch['/authentication/password'] = password;

  const parts = [cleanUri];
  if (db) parts.push(`database ${db}`);
  if (user) parts.push(`user ${user}`);
  if (password) parts.push('password routed to Credentials');

  return {
    matched: true,
    type: 'neo4j',
    variant: null,
    label: 'Neo4j',
    configPatch,
    secretPatch,
    hadPassword: Boolean(password),
    summary: parts.join(' · '),
  };
}

function fhParseSshUrl(urlStr, preferredType) {
  const u = fhParseUrlSafe(urlStr);
  if (!u || !u.hostname) return { matched: false };
  const host = u.hostname;
  const port = fhParsePort(u.port, 22);
  const user = fhSafeDecode(u.username || '');
  const password = fhSafeDecode(u.password || '');
  const rawPath = fhSafeDecode(u.pathname || '');
  const rootPath = rawPath && rawPath !== '/' ? rawPath : '';
  const type = preferredType === 'ssh-logs' ? 'ssh-logs' : 'ssh';

  const configPatch = {
    '/connection/host': host,
    '/connection/port': port,
  };
  if (user) configPatch['/connection/username'] = user;
  if (rootPath) configPatch['/logs/root'] = rootPath;
  if (password) configPatch['/credentials/method'] = 'password';

  const secretPatch = {};
  if (password) secretPatch['/credentials/password'] = password;

  const parts = [`${host}:${port}`];
  if (user) parts.push(`user ${user}`);
  if (rootPath) parts.push(`root ${rootPath}`);
  if (password) parts.push('password routed to Credentials');

  return {
    matched: true,
    type,
    variant: null,
    label: type === 'ssh-logs' ? 'SSH Logs' : 'SSH',
    configPatch,
    secretPatch,
    hadPassword: Boolean(password),
    summary: parts.join(' · '),
  };
}

function fhFindSchemaPasteUrl(schema) {
  if (!fhIsRecord(schema)) return '';
  if (typeof schema['x-paste-url'] === 'string' && schema['x-paste-url'].trim()) {
    return schema['x-paste-url'].trim();
  }
  const conn = schema.properties?.connection;
  if (fhIsRecord(conn) && typeof conn['x-paste-url'] === 'string' && conn['x-paste-url'].trim()) {
    return conn['x-paste-url'].trim();
  }
  return '';
}

function fhResolveSchemaProp(root, pathSegments) {
  if (!fhIsRecord(root) || !Array.isArray(pathSegments) || pathSegments.length === 0) return null;
  let cur = root;
  for (const seg of pathSegments) {
    if (typeof cur.$ref === 'string') {
      const resolved = fhResolveLocalRef(root, cur.$ref);
      if (!resolved) return null;
      cur = resolved;
    }
    const props = cur.properties;
    if (!fhIsRecord(props) || !fhIsRecord(props[seg])) return null;
    cur = props[seg];
  }
  if (typeof cur.$ref === 'string') {
    const resolved = fhResolveLocalRef(root, cur.$ref);
    if (resolved) cur = resolved;
  }
  return fhIsRecord(cur) ? cur : null;
}

function fhNormalizeExampleUrl(raw) {
  if (typeof raw !== 'string') return '';
  const s = raw.trim().replace(/<([^<>]+)>/g, '$1');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s) || /\s/.test(s)) return '';
  return s;
}

function fhFindSchemaUrlExample(schema, fieldPaths) {
  if (!fhIsRecord(schema) || !Array.isArray(fieldPaths)) return '';
  for (const segs of fieldPaths) {
    const prop = fhResolveSchemaProp(schema, segs);
    if (!prop) continue;
    const candidates = [];
    if (typeof prop.placeholder === 'string') candidates.push(prop.placeholder);
    if (Array.isArray(prop.examples)) candidates.push(...prop.examples);
    if (fhIsRecord(prop.items) && Array.isArray(prop.items.examples)) candidates.push(...prop.items.examples);
    for (const cand of candidates) {
      const norm = fhNormalizeExampleUrl(cand);
      if (norm) return norm;
    }
  }
  return '';
}

/** Turn schema x-paste-url patterns into a concrete example the parser accepts. */
function fhMaterializePasteUrlPattern(pattern) {
  if (typeof pattern !== 'string') return '';
  const raw = pattern.trim();
  if (!raw) return '';
  const lower = raw.toLowerCase();
  if (lower.includes('redis') && lower.includes('host')) {
    return 'redis://:pass@host:6379/0';
  }
  let s = raw.replace(/\(s\)/gi, '');
  s = s.replace(/\[[^\]]*]/g, '');
  s = s.replace(/host:port/gi, 'host:6379');
  if (s.includes('://') && !s.includes('@')) {
    if (/^redis/i.test(s)) s = s.replace('://', '://:pass@');
    else s = s.replace('://', '://user:pass@');
  }
  return s.replace(/\s+/g, '');
}

const FH_NON_URL_CONNECTOR_TYPES = new Set([
  'sqlite', 'duckdb', 'msaccess', 'h2', 'logs',
  'aws', 'gcp', 'azure', 'bigquery', 'spanner', 'firestore',
  'dynamodb', 'athena', 'cloudwatch', 'gcp-logging', 'azure-monitor',
  'cloudflare', 'pinecone', 'algolia', 'redshift', 'snowflake', 'cassandra',
]);

const FH_DEDICATED_DSN_TYPES = new Set([
  'postgres', 'mysql', 'sqlserver', 'oracle', 'mongodb', 'redis',
  'clickhouse', 'ssh', 'ssh-logs',
]);

const FH_URL_PLACEHOLDER_BY_VARIANT = Object.freeze({
  'postgres:cockroachdb': 'postgres://user:pass@host:26257/defaultdb?sslmode=verify-full',
  'postgres:yugabytedb': 'postgres://user:pass@host:5433/yugabyte?sslmode=require',
  'postgres:supabase': 'postgres://user:pass@host:5432/postgres?sslmode=verify-full',
  'postgres:neon': 'postgres://user:pass@host:5432/neondb?sslmode=verify-full',
  'postgres:azure': 'postgres://user:pass@host:5432/db?sslmode=verify-full',
  'mysql:mariadb': 'mariadb://user:pass@host:3306/db?ssl-mode=REQUIRED',
  'mysql:tidb': 'mysql://user:pass@host:4000/db?ssl-mode=REQUIRED',
  'mysql:oceanbase': 'mysql://user:pass@host:2881/db',
  'mysql:starrocks': 'mysql://user:pass@host:9030/db',
  'mysql:doris': 'mysql://user:pass@host:9030/db',
  'mysql:azure': 'mysql://user:pass@host:3306/db?ssl-mode=VERIFY_IDENTITY',
  'mysql:planetscale': 'mysql://user:pass@host:3306/db?ssl-mode=VERIFY_IDENTITY',
  'oracle:autonomous': 'oracle://user:pass@host:1522/service',
  'mongodb:atlas': 'mongodb+srv://user:pass@cluster.mongodb.net/db?authSource=admin',
  'mongodb:firestore': 'mongodb+srv://user:pass@host/db',
  'mongodb:documentdb': 'mongodb://user:pass@host:27017/db?tls=true',
  'mongodb:cosmosdb': 'mongodb://user:pass@host:10255/db?tls=true',
  'redis:azure': 'rediss://:pass@host:6380/0',
  'redis:upstash': 'rediss://default:pass@host:6379/0',
  'redis:elasticache': 'rediss://:pass@host:6379/0',
  'redis:memorystore': 'rediss://:pass@host:6379/0',
  'neo4j:aura': 'neo4j+s://user:pass@a1b2c3d4.databases.neo4j.io/neo4j',
});

const FH_URL_PLACEHOLDER_BY_TYPE = Object.freeze({
  postgres: 'postgres://user:pass@host:5432/db?sslmode=require',
  mysql: 'mysql://user:pass@host:3306/db?ssl-mode=REQUIRED',
  sqlserver: 'sqlserver://user:pass@host:1433/db',
  oracle: 'oracle://user:pass@host:1521/service',
  mongodb: 'mongodb://user:pass@host:27017/db?authSource=admin',
  redis: 'redis://:pass@host:6379/0',
  clickhouse: 'clickhouses://user:pass@host:8443/default',
  neo4j: 'neo4j://user:pass@host:7687/neo4j',
  ssh: 'ssh://user@host:22',
  'ssh-logs': 'ssh://user@host:22/var/log',
  http: 'https://api.example.com',
  'mcp-server': 'https://mcp.example.com/mcp',
  prometheus: 'https://prometheus.example.com',
  alertmanager: 'https://alertmanager.example.com',
  loki: 'http://loki.dev.internal:3100',
  elasticsearch: 'https://search.example.test:9200',
  opensearch: 'https://search.example.test:9200',
  qdrant: 'https://xyz.us-east4-0.gcp.cloud.qdrant.io:6333',
  weaviate: 'https://abc123.c0.europe-west3.gcp.weaviate.cloud',
  chroma: 'https://api.trychroma.com',
  meilisearch: 'https://ms-0123456789ab-1234.lon.meilisearch.io',
  typesense: 'https://xyz.a1.typesense.net',
  influxdb: 'https://influxdb.example.com:8181',
  milvus: 'https://in03-0123456789abcdef.serverless.gcp-us-west1.cloud.zilliz.com',
  trino: 'https://trino.example.com:8443',
  databricks: 'https://dbc-a1b2c3d4-e5f6.cloud.databricks.com',
  kubernetes: 'https://kubernetes.example.com:6443',
  'azure-ai-search': 'https://contoso-search.search.windows.net',
  cosmosdb: 'https://acme.documents.azure.com',
  'firebase-rtdb': 'https://acme-default-rtdb.firebaseio.com',
  s3: 'https://account-id.r2.cloudflarestorage.com',
});

const FH_SCHEMA_URL_EXAMPLE_PATHS = Object.freeze([
  ['url'],
  ['connection', 'url'],
  ['connection', 'baseUrl'],
  ['baseUrls'],
  ['endpoint'],
  ['databaseUrl'],
  ['server'],
  ['host'],
]);

const FH_GENERIC_PASTE_HINT = 'Paste URL to fill host, port, database, or credentials…';

/**
 * Reports whether the given connector type accepts a connection URL / DSN in the quick-paste bar.
 */
export function supportsConnectionUrlPaste(type = '', schema = null, variant = null) {
  const t = String(type || '').trim().toLowerCase();
  const v = String(variant || '').trim().toLowerCase();
  if (v && Object.hasOwn(FH_URL_PLACEHOLDER_BY_VARIANT, `${t}:${v}`)) return true;
  if (fhFindSchemaPasteUrl(schema)) return true;
  if (FH_NON_URL_CONNECTOR_TYPES.has(t)) return false;
  return true;
}

/**
 * Example connection URL / DSN for the quick-paste field, aligned with parseConnectionString().
 */
export function connectionUrlPlaceholder(type = '', schema = null, variant = null) {
  const t = String(type || '').trim().toLowerCase();
  const v = String(variant || '').trim().toLowerCase();

  if (v && Object.hasOwn(FH_URL_PLACEHOLDER_BY_VARIANT, `${t}:${v}`)) {
    return FH_URL_PLACEHOLDER_BY_VARIANT[`${t}:${v}`];
  }

  const schemaPaste = fhMaterializePasteUrlPattern(fhFindSchemaPasteUrl(schema));
  if (schemaPaste) return schemaPaste;

  if (FH_NON_URL_CONNECTOR_TYPES.has(t)) return '';

  if (t === 'neo4j') {
    const ex = fhFindSchemaUrlExample(schema, [['uri']]);
    if (ex) return ex;
    return FH_URL_PLACEHOLDER_BY_TYPE.neo4j;
  }

  if (FH_DEDICATED_DSN_TYPES.has(t)) {
    return FH_URL_PLACEHOLDER_BY_TYPE[t];
  }

  const ex = fhFindSchemaUrlExample(schema, FH_SCHEMA_URL_EXAMPLE_PATHS);
  if (ex) return ex;

  if (Object.hasOwn(FH_URL_PLACEHOLDER_BY_TYPE, t)) {
    return FH_URL_PLACEHOLDER_BY_TYPE[t];
  }

  return FH_GENERIC_PASTE_HINT;
}

// ── B. Auto-Proposed Connection Name Slug ───────────────────────────────────────────────────────

export function slugifyName(raw) {
  if (typeof raw !== 'string') return '';
  const cleaned = raw
    .trim()
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .replace(/^[^a-z]+/, '')
    .slice(0, 64)
    .replace(/-+$/g, '');
  return cleaned;
}

export function validateConnectionName(name) {
  const val = typeof name === 'string' ? name.trim() : '';
  if (!val) {
    return 'Name the connection, for example dev-db.';
  }
  if (val.length <= 64 && CONNECTION_NAME_SLUG_RE.test(val)) {
    return null;
  }
  const example = slugifyName(val) || 'dev-db';
  return `${val} is not a slug. Use lowercase letters, digits and dashes, for example ${example}.`;
}

function fhExtractHostname(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.includes('://')) {
    const u = fhParseUrlSafe(trimmed);
    if (u?.hostname) return u.hostname.toLowerCase();
  }
  // Handle host:port or [ipv6]:port
  const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(trimmed);
  if (bracketed) return bracketed[1].toLowerCase();
  const stripped = trimmed.split('/')[0].split('?')[0];
  const colonCount = (stripped.match(/:/g) || []).length;
  if (colonCount === 1) return stripped.split(':')[0].toLowerCase();
  return stripped.toLowerCase();
}

function fhIsLoopbackHost(host) {
  const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return false;
  if (FH_LOOPBACK_HOSTS.has(h)) return true;
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h)) return true;
  return false;
}

function fhFirstMeaningfulDnsLabel(host, typeSlug) {
  const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return '';
  // Pure IPv4 or IPv6 literal
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h) || h.includes(':')) {
    return slugifyName(`${typeSlug || 'conn'}-${h}`);
  }
  const labels = h.split('.').filter(Boolean);
  if (!labels.length) return '';
  const candidates = labels.length >= 2 ? labels.slice(0, -1) : labels;
  for (const label of candidates) {
    if (!FH_GENERIC_DNS_LABELS.has(label) && !/^\d+$/.test(label) && label.length >= 2) {
      const s = slugifyName(label);
      if (s) return s;
    }
  }
  return slugifyName(labels[0]) || slugifyName(`${typeSlug || 'conn'}-${labels[0]}`);
}

function fhFindConfigKey(config, keyNames) {
  if (!fhIsRecord(config)) return null;
  const targets = new Set(keyNames);
  const queue = [{ obj: config, prefix: [] }];
  const seen = new Set();
  while (queue.length > 0) {
    const { obj, prefix } = queue.shift();
    if (!fhIsRecord(obj) || seen.has(obj)) continue;
    seen.add(obj);
    for (const key of keyNames) {
      if (Object.hasOwn(obj, key)) {
        const val = obj[key];
        if (typeof val === 'string' && val.trim()) {
          return { key, value: val.trim(), path: [...prefix, key] };
        }
        if (Array.isArray(val) && val.length > 0 && typeof val[0] === 'string' && val[0].trim()) {
          return { key, value: val[0].trim(), array: val, path: [...prefix, key] };
        }
      }
    }
    for (const [k, v] of Object.entries(obj)) {
      if (!targets.has(k) && fhIsRecord(v) && !FH_OPTIONAL_HOST_SECTIONS.has(k)) {
        queue.push({ obj: v, prefix: [...prefix, k] });
      }
    }
  }
  return null;
}

function fhFindDbFilePickerPath(schema, config) {
  if (!fhIsRecord(schema) || !fhIsRecord(config)) return '';
  const fields = compileFormSchemaFields(schema, 'dev', [], config);
  for (const f of fields) {
    if (f.filePicker && f.filePicker.endsWith('-database')) {
      const v = getByPointer(config, f.pointer);
      if (typeof v === 'string' && v.trim()) return v.trim();
    }
  }
  return '';
}

function fhDeduplicateSlug(base, takenNames) {
  if (!base) return '';
  const taken = new Set();
  if (takenNames instanceof Set) {
    for (const n of takenNames) if (typeof n === 'string') taken.add(n.trim().toLowerCase());
  } else if (Array.isArray(takenNames)) {
    for (const n of takenNames) if (typeof n === 'string') taken.add(n.trim().toLowerCase());
  }
  const cleanBase = base.slice(0, 64).replace(/-+$/g, '');
  if (!taken.has(cleanBase)) return cleanBase;
  for (let i = 2; i < 1000; i++) {
    const suffix = `-${i}`;
    const trimmed = cleanBase.slice(0, Math.max(1, 64 - suffix.length)).replace(/-+$/g, '');
    const candidate = `${trimmed}${suffix}`;
    if (!taken.has(candidate)) return candidate;
  }
  return cleanBase;
}

function fhMakeSlugFromCandidate(raw, typeSlug) {
  const s = slugifyName(raw);
  if (s) return s;
  if (raw && typeSlug) return slugifyName(`${typeSlug}-${raw}`);
  return '';
}

/**
 * Propose a connection slug plus its provenance `{ name, source }` following GateRook's exact precedence.
 */
export function proposeConnectionNameDetail({
  type = '',
  config = {},
  schema = null,
  selectedDatabases = null,
  takenNames = null,
} = {}) {
  const cfg = fhIsRecord(config) ? config : {};
  const typeSlug = slugifyName(String(type || ''));

  const finish = (rawCandidate, source) => {
    const slug = fhMakeSlugFromCandidate(rawCandidate, typeSlug);
    if (!slug) return null;
    return { name: fhDeduplicateSlug(slug, takenNames), source };
  };

  // 1. Single selected database
  let dbs = Array.isArray(selectedDatabases) ? selectedDatabases.filter(d => typeof d === 'string' && d.trim()) : null;
  if (!dbs || dbs.length === 0) {
    const fromConn = getByPointer(cfg, '/connection/databases');
    const fromRoot = getByPointer(cfg, '/databases');
    const arr = Array.isArray(fromConn) ? fromConn : (Array.isArray(fromRoot) ? fromRoot : null);
    if (arr) dbs = arr.filter(d => typeof d === 'string' && d.trim());
  }
  if (dbs && dbs.length === 1) {
    const hit = finish(dbs[0], 'selected database');
    if (hit) return hit;
  }

  // 2. DB file stem (`x-file-picker` ending `-database`)
  const dbFilePath = fhFindDbFilePickerPath(schema, cfg);
  if (dbFilePath) {
    const baseName = dbFilePath.replace(/\\/g, '/').split('/').filter(Boolean).pop() || '';
    const stem = baseName.replace(/\.[^.]+$/, '');
    const hit = finish(stem || baseName, 'database file');
    if (hit) return hit;
  }

  // 3. Kubernetes `context`
  const k8sCtx = getByPointer(cfg, '/context') || getByPointer(cfg, '/connection/context');
  if (typeof k8sCtx === 'string' && k8sCtx.trim()) {
    const hit = finish(k8sCtx.trim(), 'Kubernetes context');
    if (hit) return hit;
  }

  // 4. Resource keys
  const resourceHit = fhFindConfigKey(cfg, [
    'database', 'databaseName', 'dbName', 'keyspace', 'index',
    'bucket', 'instance', 'cluster', 'workspace', 'project',
  ]);
  if (resourceHit && typeof resourceHit.value === 'string') {
    const hit = finish(resourceHit.value, resourceHit.key);
    if (hit) return hit;
  }

  // 5. First tag (`scopes`, `resourceNames`, `buckets`, `logGroups`, `zones`, `baseUrls`)
  const tagHit = fhFindConfigKey(cfg, ['scopes', 'resourceNames', 'buckets', 'logGroups', 'zones', 'baseUrls']);
  if (tagHit) {
    let raw = tagHit.value;
    if (tagHit.key === 'scopes' || tagHit.key === 'resourceNames') {
      raw = raw.replace(/^(?:projects|folders|organizations)\//i, '');
    } else if (tagHit.key === 'baseUrls') {
      raw = fhFirstMeaningfulDnsLabel(fhExtractHostname(raw), typeSlug);
    } else if (tagHit.key === 'logGroups') {
      const segs = raw.split('/').filter(Boolean);
      raw = segs.pop() || raw;
    }
    const hit = finish(raw, tagHit.key);
    if (hit) return hit;
  }

  // 6. `account` / `profile`
  const acctHit = fhFindConfigKey(cfg, ['account', 'profile']);
  if (acctHit) {
    const hit = finish(acctHit.value, acctHit.key);
    if (hit) return hit;
  }

  // 7. Address key (`host`, `endpoint`, `url`, `uri`, `server`) with loopback-over-SSH tunnel rule!
  const addrHit = fhFindConfigKey(cfg, ['host', 'endpoint', 'url', 'uri', 'server']);
  if (addrHit) {
    const targetHost = fhExtractHostname(addrHit.value);
    if (targetHost) {
      if (fhIsLoopbackHost(targetHost)) {
        const tunnelRaw = getByPointer(cfg, '/sshTunnel/host') || getByPointer(cfg, '/jump/host') || '';
        const tunnelHost = fhExtractHostname(tunnelRaw);
        if (tunnelHost && !fhIsLoopbackHost(tunnelHost)) {
          const tunnelLabel = fhFirstMeaningfulDnsLabel(tunnelHost, typeSlug);
          const hit = finish(tunnelLabel, 'SSH tunnel host');
          if (hit) return hit;
        }
        const localSlug = typeSlug ? `${typeSlug}-local` : 'local';
        const hit = finish(localSlug, 'local address');
        if (hit) return hit;
      } else {
        const label = fhFirstMeaningfulDnsLabel(targetHost, typeSlug);
        const hit = finish(label, addrHit.key);
        if (hit) return hit;
      }
    }
  }

  return { name: '', source: '' };
}

export function proposeConnectionName(opts = {}) {
  return proposeConnectionNameDetail(opts).name;
}

// ── C. Live LOCAL & SERVICE Suggestions Controller ──────────────────────────────────────────────

export function mergeSuggestions(localResult, serviceResult) {
  const localFields = fhIsRecord(localResult?.fields) ? localResult.fields : {};
  const serviceFields = fhIsRecord(serviceResult?.fields) ? serviceResult.fields : {};
  const allPointers = new Set([...Object.keys(localFields), ...Object.keys(serviceFields)]);
  const mergedFields = {};

  for (const ptr of allPointers) {
    const lf = fhIsRecord(localFields[ptr]) ? localFields[ptr] : null;
    const sf = fhIsRecord(serviceFields[ptr]) ? serviceFields[ptr] : null;
    const options = [];
    const seen = new Set();
    const pushOpts = list => {
      if (!Array.isArray(list)) return;
      for (const opt of list) {
        if (!fhIsRecord(opt) || typeof opt.value !== 'string' || !opt.value) continue;
        if (seen.has(opt.value)) continue;
        seen.add(opt.value);
        options.push({
          value: opt.value,
          label: typeof opt.label === 'string' && opt.label ? opt.label : opt.value,
          detail: typeof opt.detail === 'string' ? opt.detail : '',
        });
      }
    };
    pushOpts(sf?.options);
    pushOpts(lf?.options);

    const hasServiceVal = typeof sf?.value === 'string' && sf.value.trim() !== '';
    const hasLocalVal = typeof lf?.value === 'string' && lf.value.trim() !== '';
    const value = hasServiceVal ? sf.value : (hasLocalVal ? lf.value : '');
    const source = hasServiceVal
      ? (sf.source || lf?.source || '')
      : (hasLocalVal ? (lf.source || sf?.source || '') : (sf?.source || lf?.source || ''));
    const complete = Boolean(sf?.complete || lf?.complete);

    mergedFields[ptr] = { options, value, source, complete };
  }

  const notes = [];
  const seenNotes = new Set();
  for (const list of [localResult?.notes, serviceResult?.notes]) {
    if (!Array.isArray(list)) continue;
    for (const n of list) {
      if (typeof n !== 'string' || !n.trim() || seenNotes.has(n.trim())) continue;
      seenNotes.add(n.trim());
      notes.push(n.trim());
    }
  }

  return { fields: mergedFields, notes };
}

export function renderHelperNotes(doc, notes = [], loadingService = false) {
  const list = Array.isArray(notes) ? notes.filter(n => typeof n === 'string' && n.trim()) : [];
  const alert = doc.createElement('div');
  alert.className = 'gw-alert gw-alert--info gw-alert--compact grai-helper-notes';
  alert.setAttribute('role', 'status');
  alert.hidden = !loadingService && list.length === 0;

  // Lightbulb icon
  const icon = fhMakeSvg(doc, 'gw-icon gw-alert__icon', [
    ['path', { d: 'M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5' }],
    ['path', { d: 'M9 18h6' }],
    ['path', { d: 'M10 22h4' }],
  ]);
  alert.appendChild(icon);

  const content = doc.createElement('div');
  content.className = 'gw-alert__content';
  for (const note of list) {
    const p = doc.createElement('p');
    p.className = 'gw-alert__body';
    p.textContent = note;
    content.appendChild(p);
  }
  if (loadingService) {
    const row = doc.createElement('p');
    row.className = 'gw-alert__body grai-helper-notes__loading';
    const spin = doc.createElement('span');
    spin.className = 'gw-spinner gw-spinner--sm';
    spin.setAttribute('aria-hidden', 'true');
    row.appendChild(spin);
    const txt = doc.createElement('span');
    txt.textContent = 'Checking service for suggestions…';
    row.appendChild(txt);
    content.appendChild(row);
  }
  alert.appendChild(content);
  return alert;
}

export function createSuggestionController(opts = {}) {
  const win = opts.win || globalThis;
  const doc = opts.doc || win.document;
  const mode = opts.mode === 'edit' ? 'edit' : 'create';
  const localDelayMs = typeof opts.localDelayMs === 'number' ? opts.localDelayMs : 350;
  const serviceDelayMs = typeof opts.serviceDelayMs === 'number' ? opts.serviceDelayMs : 900;

  let localTimer = null;
  let serviceTimer = null;
  let localSeq = 0;
  let serviceSeq = 0;
  let lastLocalFp = '';
  let lastServiceFp = '';
  let inFlightLocalFp = '';
  let inFlightServiceFp = '';
  let localResult = { fields: {}, notes: [] };
  let serviceResult = { fields: {}, notes: [] };
  let merged = { fields: {}, notes: [] };
  let loadingService = false;
  let destroyed = false;

  const autoFilledMeta = {}; // pointer -> { value, source }
  const pendingScheme = new Map(); // pointer -> { value, source }

  const canSuggest = () => {
    if (destroyed) return false;
    if (typeof opts.requestSuggest === 'function') return true;
    return opts.transport?.mode === 'loopback' && typeof opts.transport?.requestHttp === 'function';
  };

  const doRequest = body => {
    if (typeof opts.requestSuggest === 'function') return opts.requestSuggest(body);
    const timeout = body.startConnector ? 120_000 : body.scope === 'service' ? 16_000 : 6_000;
    return opts.transport.requestHttp('POST', '/api/connections/suggest', body, {}, timeout);
  };

  const buildLocalFingerprint = () => {
    const type = opts.getType?.() || '';
    const env = opts.getEnv?.() || 'dev';
    const config = opts.getConfig?.() || {};
    const existing = opts.getExisting?.() || '';
    return JSON.stringify({ type, env, config, existing });
  };

  const buildServiceFingerprint = () => {
    const type = opts.getType?.() || '';
    const env = opts.getEnv?.() || 'dev';
    const config = opts.getConfig?.() || {};
    const secrets = opts.getSecrets?.() || {};
    const existing = opts.getExisting?.() || '';
    return JSON.stringify({ type, env, config, secrets, existing });
  };

  const recomputeAndApply = () => {
    merged = mergeSuggestions(localResult, serviceResult);
    const newlyFilled = [];

    for (const [ptr, fieldSugg] of Object.entries(merged.fields)) {
      if (!fieldSugg || !fieldSugg.value) continue;
      const curVal = opts.getFieldValue?.(ptr);
      const source = fieldSugg.source || 'detected settings';

      // Special case: http:// / https:// scheme completion applies on blur even if user typed bare host!
      if (fieldSugg.source === 'scheme-probe' && typeof curVal === 'string' && curVal.trim() && !curVal.includes('://')) {
        const bare = curVal.trim();
        if (fieldSugg.value === `https://${bare}` || fieldSugg.value === `http://${bare}`) {
          pendingScheme.set(ptr, { value: fieldSugg.value, source: 'TLS/HTTP scheme probe' });
          continue;
        }
      }

      const isUserDirty = Boolean(opts.isFieldDirty?.(ptr));
      if (isUserDirty) continue;

      const defaultVal = opts.getFieldDefault?.(ptr);
      const prevAuto = autoFilledMeta[ptr]?.value;
      const isUntouched = fhIsEmptyVal(curVal) || curVal === defaultVal || (prevAuto !== undefined && curVal === prevAuto);
      if (!isUntouched) continue;

      if (curVal !== fieldSugg.value) {
        autoFilledMeta[ptr] = { value: fieldSugg.value, source };
        opts.setFieldValue?.(ptr, fieldSugg.value, autoFilledMeta[ptr]);
        newlyFilled.push(ptr);
      } else if (!autoFilledMeta[ptr] && prevAuto === undefined && fhIsEmptyVal(defaultVal)) {
        autoFilledMeta[ptr] = { value: fieldSugg.value, source };
      }
    }

    opts.onUpdate?.({
      fields: merged.fields,
      notes: merged.notes,
      loadingService,
      autoFilledMeta: { ...autoFilledMeta },
      newlyFilled,
    });
  };

  const runLocal = async (startConnector = false) => {
    if (!canSuggest()) return;
    const type = opts.getType?.() || '';
    if (!type) return;
    const fp = buildLocalFingerprint();
    if ((!startConnector && fp === lastLocalFp) || fp === inFlightLocalFp) return;
    inFlightLocalFp = fp;
    const seq = ++localSeq;

    const body = {
      type,
      env: opts.getEnv?.() || 'dev',
      config: opts.getConfig?.() || {},
      scope: 'local',
    };
    if (startConnector) body.startConnector = true;
    const existing = opts.getExisting?.() || '';
    if (existing) body.existing = existing;

    try {
      const res = await doRequest(body);
      if (inFlightLocalFp === fp) inFlightLocalFp = '';
      if (destroyed || seq !== localSeq || buildLocalFingerprint() !== fp) return;
      lastLocalFp = fp;
      localResult = fhIsRecord(res) ? res : { fields: {}, notes: [] };
      recomputeAndApply();
    } catch {
      if (inFlightLocalFp === fp) inFlightLocalFp = '';
      if (startConnector && !destroyed && seq === localSeq && buildLocalFingerprint() === fp) {
        localResult = { ...localResult, skipped: true, notes: ['Unable to load connector suggestions. Try again.'] };
        recomputeAndApply();
      }
    } finally {
      if (!destroyed && seq === localSeq && !localResult.skipped && serviceResult.skipped) schedule('service');
    }
  };

  const runService = async () => {
    if (!canSuggest()) return;
    if (mode === 'edit' && !opts.isDirty?.()) return;
    // MySQL service suggestions would sign in and list databases as the
    // person types. Only Load databases should trigger that probe.
    const type = opts.getType?.() || '';
    if (!type || type === 'mysql') return;
    // Never send form secrets to an idle connector. Retry after local
    // suggestions establish that a worker is available for this form.
    if (localResult.skipped || inFlightLocalFp) {
      serviceResult = { skipped: true };
      lastServiceFp = '';
      return;
    }
    const fp = buildServiceFingerprint();
    if (fp === lastServiceFp || fp === inFlightServiceFp) return;
    inFlightServiceFp = fp;
    const seq = ++serviceSeq;

    const body = {
      type,
      env: opts.getEnv?.() || 'dev',
      config: opts.getConfig?.() || {},
      secrets: opts.getSecrets?.() || {},
      scope: 'service',
    };
    const existing = opts.getExisting?.() || '';
    if (existing) body.existing = existing;

    loadingService = true;
    opts.onUpdate?.({
      fields: merged.fields,
      notes: merged.notes,
      loadingService,
      autoFilledMeta: { ...autoFilledMeta },
      newlyFilled: [],
    });

    try {
      const res = await doRequest(body);
      if (inFlightServiceFp === fp) inFlightServiceFp = '';
      if (destroyed || seq !== serviceSeq || buildServiceFingerprint() !== fp) return;
      lastServiceFp = res?.skipped ? '' : fp;
      serviceResult = fhIsRecord(res) ? res : { fields: {}, notes: [] };
      if (serviceResult.skipped) localResult = { ...localResult, skipped: true };
      loadingService = false;
      recomputeAndApply();
    } catch {
      if (inFlightServiceFp === fp) inFlightServiceFp = '';
      if (!destroyed && seq === serviceSeq) {
        loadingService = false;
        opts.onUpdate?.({
          fields: merged.fields,
          notes: merged.notes,
          loadingService,
          autoFilledMeta: { ...autoFilledMeta },
          newlyFilled: [],
        });
      }
    }
  };

  const schedule = (which = 'both') => {
    if (!canSuggest()) return;
    if (which === 'both' || which === 'local') {
      if (localTimer !== null) win.clearTimeout(localTimer);
      localTimer = win.setTimeout(() => {
        localTimer = null;
        void runLocal();
      }, localDelayMs);
    }
    if (which === 'both' || which === 'service') {
      if (mode === 'edit' && !opts.isDirty?.()) return;
      if (serviceTimer !== null) win.clearTimeout(serviceTimer);
      serviceTimer = win.setTimeout(() => {
        serviceTimer = null;
        void runService();
      }, serviceDelayMs);
    }
  };

  const applySchemeCompletionOnBlur = pointer => {
    const pending = pendingScheme.get(pointer);
    if (!pending) return false;
    const curVal = opts.getFieldValue?.(pointer);
    if (typeof curVal !== 'string' || !curVal.trim() || curVal.includes('://')) {
      pendingScheme.delete(pointer);
      return false;
    }
    const bare = curVal.trim();
    if (pending.value === `https://${bare}` || pending.value === `http://${bare}`) {
      pendingScheme.delete(pointer);
      autoFilledMeta[pointer] = { value: pending.value, source: pending.source };
      opts.setFieldValue?.(pointer, pending.value, autoFilledMeta[pointer]);
      opts.onUpdate?.({
        fields: merged.fields,
        notes: merged.notes,
        loadingService,
        autoFilledMeta: { ...autoFilledMeta },
        newlyFilled: [pointer],
      });
      return true;
    }
    return false;
  };

  const clearAutoFilled = pointer => {
    delete autoFilledMeta[pointer];
    pendingScheme.delete(pointer);
  };

  const renderFieldSuggestions = (pointer, currentValue, isTags, onPick) => {
    const fieldSugg = merged.fields?.[pointer];
    const allOptions = Array.isArray(fieldSugg?.options) ? fieldSugg.options : [];
    if (allOptions.length === 0) return null;

    const currentSet = isTags
      ? new Set((Array.isArray(currentValue) ? currentValue : []).map(String))
      : new Set(currentValue !== undefined && currentValue !== null && currentValue !== '' ? [String(currentValue)] : []);

    const wrap = doc.createElement('div');
    wrap.className = 'grai-suggestions';
    wrap.setAttribute('data-suggestions-for', pointer);

    const dlId = `grai-dl-${pointer.replace(/[^a-zA-Z0-9_-]/g, '-')}`;
    const datalist = doc.createElement('datalist');
    datalist.id = dlId;
    for (const opt of allOptions) {
      const o = doc.createElement('option');
      o.value = opt.value;
      if (opt.label && opt.label !== opt.value) o.textContent = opt.label;
      else if (opt.detail) o.textContent = opt.detail;
      datalist.appendChild(o);
    }
    wrap.appendChild(datalist);

    const visibleChips = allOptions.filter(opt => !currentSet.has(opt.value)).slice(0, 8);
    if (visibleChips.length > 0) {
      const row = doc.createElement('div');
      row.className = 'grai-suggestion-chips';
      for (const opt of visibleChips) {
        const btn = doc.createElement('button');
        btn.type = 'button';
        btn.className = 'gw-btn gw-btn--link gw-mono grai-suggestion-chip';
        btn.setAttribute('data-suggestion-value', opt.value);
        if (opt.detail) btn.setAttribute('title', opt.detail);
        btn.textContent = opt.label || opt.value;
        btn.addEventListener('click', () => {
          onPick?.(opt.value, opt);
        });
        row.appendChild(btn);
      }
      wrap.appendChild(row);
    }

    wrap.datalistId = dlId;
    wrap.chipCount = visibleChips.length;
    return wrap;
  };

  const reset = () => {
    if (localTimer !== null) win.clearTimeout(localTimer);
    if (serviceTimer !== null) win.clearTimeout(serviceTimer);
    localTimer = null;
    serviceTimer = null;
    localSeq++;
    serviceSeq++;
    lastLocalFp = '';
    lastServiceFp = '';
    inFlightLocalFp = '';
    inFlightServiceFp = '';
    localResult = { fields: {}, notes: [] };
    serviceResult = { fields: {}, notes: [] };
    merged = { fields: {}, notes: [] };
    loadingService = false;
    pendingScheme.clear();
    for (const k of Object.keys(autoFilledMeta)) delete autoFilledMeta[k];
  };

  const destroy = () => {
    if (destroyed) return;
    destroyed = true;
    reset();
  };

  const helperNotes = (notes = merged.notes, loading = loadingService) => {
    const alert = renderHelperNotes(doc, notes, loading);
    if (!localResult.skipped) return alert;
    alert.hidden = false;
    const start = doc.createElement('button');
    start.type = 'button';
    start.className = 'gw-btn gw-btn--secondary gw-btn--sm';
    start.textContent = 'Load connector suggestions';
    start.addEventListener('click', async () => {
      start.disabled = true;
      start.textContent = 'Starting connector…';
      await runLocal(true);
      start.disabled = false;
      start.textContent = 'Load connector suggestions';
    });
    alert.appendChild(start);
    return alert;
  };

  return {
    schedule,
    runLocal,
    runService,
    applySchemeCompletionOnBlur,
    clearAutoFilled,
    getState: () => ({
      fields: merged.fields,
      notes: merged.notes,
      loadingService,
      autoFilledMeta: { ...autoFilledMeta },
    }),
    getAutoFilled: pointer => autoFilledMeta[pointer] || null,
    renderFieldSuggestions,
    renderHelperNotes: helperNotes,
    reset,
    destroy,
  };
}

// ── D. Interactive Discovery Pickers ────────────────────────────────────────────────────────────

function fhFormatBytes(size) {
  if (!Number.isFinite(size) || size < 0) return '';
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  if (size < 1024 * 1024 * 1024) return `${(size / (1024 * 1024)).toFixed(1)} MB`;
  return `${(size / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}

/**
 * Interactive Database Picker (`x-database-selection`) calling `POST /api/connections/databases`.
 */
export function createDatabasePicker(opts = {}) {
  const win = opts.win || globalThis;
  const doc = opts.doc || win.document;
  const spec = fhIsRecord(opts.spec) ? opts.spec : { path: '/connection/databases', legacyPath: '/connection/database' };
  const targetPath = spec.path || '/connection/databases';
  const legacyPath = spec.legacyPath || '';
  const mode = opts.mode === 'edit' ? 'edit' : 'create';
  const autoLoadDelayMs = typeof opts.autoLoadDelayMs === 'number' ? opts.autoLoadDelayMs : 1500;

  let discovered = [];
  let loadedOnce = false;
  let discoveryComplete = true;
  let loading = false;
  let statusText = '';
  let statusTone = 'muted';
  let searchQuery = '';
  let errorText = '';
  let autoTimer = null;
  let lastAutoFp = '';
  let requestVersion = 0;
  let confirmation = null;
  let destroyed = false;

  const canDiscover = () => {
    if (destroyed) return false;
    if (typeof opts.requestDatabases === 'function') return true;
    return opts.transport?.mode === 'loopback' && typeof opts.transport?.requestHttp === 'function';
  };

  const doRequest = body => {
    if (typeof opts.requestDatabases === 'function') return opts.requestDatabases(body);
    return opts.transport.requestHttp('POST', '/api/connections/databases', body, {}, 16_000);
  };

  const getSelected = () => {
    const cur = opts.getSelected?.();
    if (Array.isArray(cur) && cur.length > 0) {
      return [...new Set(cur.map(v => String(v).trim()).filter(Boolean))];
    }
    return [];
  };

  // Migrate legacy single `/connection/database` into `/connection/databases` immediately!
  const migrateLegacy = () => {
    const cur = getSelected();
    if (cur.length > 0 || !legacyPath) return cur;
    const legacyVal = opts.getLegacyValue?.(legacyPath);
    if (typeof legacyVal === 'string' && legacyVal.trim()) {
      const migrated = [legacyVal.trim()];
      opts.onChange?.(migrated, { migratedFromLegacy: true, legacyPath });
      return migrated;
    }
    return [];
  };

  const root = doc.createElement('div');
  root.className = 'grai-discovery-box gw-stack gw-stack--sm';
  root.setAttribute('data-discovery-kind', 'database');
  root.setAttribute('data-discovery-path', targetPath);

  const header = doc.createElement('div');
  header.className = 'grai-row grai-row--between';
  const titleEl = doc.createElement('h3');
  titleEl.className = 'grai-section-title';
  titleEl.textContent = spec.title || 'Databases';
  if (spec.required) {
    const req = doc.createElement('span');
    req.className = 'gw-field__required';
    req.textContent = ' Required';
    titleEl.appendChild(req);
  }
  const loadBtn = doc.createElement('button');
  loadBtn.type = 'button';
  loadBtn.className = 'gw-btn gw-btn--secondary gw-btn--sm';
  loadBtn.setAttribute('data-db-picker-action', 'load');
  loadBtn.textContent = 'Load databases';
  header.appendChild(titleEl);
  header.appendChild(loadBtn);
  root.appendChild(header);

  const statusEl = doc.createElement('p');
  statusEl.className = 'grai-muted';
  statusEl.setAttribute('data-db-picker-status', '');
  root.appendChild(statusEl);

  const partialAlert = doc.createElement('div');
  partialAlert.className = 'gw-alert gw-alert--warning gw-alert--compact';
  partialAlert.setAttribute('data-db-picker-partial', '');
  partialAlert.hidden = true;
  const partialContent = doc.createElement('div');
  partialContent.className = 'gw-alert__content';
  const partialBody = doc.createElement('p');
  partialBody.className = 'gw-alert__body';
  partialBody.textContent = 'Showing a partial list of databases. Some databases may not be visible to this account.';
  partialContent.appendChild(partialBody);
  partialAlert.appendChild(partialContent);
  root.appendChild(partialAlert);

  const searchInput = doc.createElement('input');
  searchInput.type = 'search';
  searchInput.className = 'gw-input gw-input--sm';
  searchInput.placeholder = 'Filter databases…';
  searchInput.setAttribute('aria-label', 'Filter databases');
  searchInput.setAttribute('data-db-picker-search', '');
  searchInput.hidden = true;
  root.appendChild(searchInput);

  const listEl = doc.createElement('div');
  listEl.className = 'grai-db-checkbox-list';
  listEl.setAttribute('data-db-picker-list', '');
  root.appendChild(listEl);

  // Manual database entry fallback (useful when offline, partial discovery, or MCP widget mode)
  const manualRow = doc.createElement('div');
  manualRow.className = 'grai-row';
  const manualInput = doc.createElement('input');
  manualInput.type = 'text';
  manualInput.className = 'gw-input gw-input--sm gw-input--mono grai-grow';
  manualInput.placeholder = 'Add database name manually…';
  manualInput.setAttribute('aria-label', 'Add database name');
  manualInput.setAttribute('data-db-picker-manual', '');
  manualInput.setAttribute('data-field-pointer', targetPath);
  const manualAddBtn = doc.createElement('button');
  manualAddBtn.type = 'button';
  manualAddBtn.className = 'gw-btn gw-btn--ghost gw-btn--sm';
  manualAddBtn.setAttribute('data-db-picker-action', 'add-manual');
  manualAddBtn.textContent = 'Add';
  manualRow.appendChild(manualInput);
  manualRow.appendChild(manualAddBtn);
  root.appendChild(manualRow);

  const errEl = doc.createElement('p');
  errEl.className = 'gw-field__error';
  errEl.setAttribute('data-field-error-for', targetPath);
  errEl.setAttribute('role', 'alert');
  errEl.hidden = true;
  root.appendChild(errEl);

  const render = () => {
    const selected = getSelected();
    const selectedSet = new Set(selected);
    // Preserve previously selected databases even if not present in discovered list!
    const combined = [...new Set([...discovered, ...selected])];

    loadBtn.disabled = loading || !canDiscover();
    loadBtn.setAttribute('aria-busy', String(loading));
    loadBtn.textContent = loading ? 'Loading…' : (loadedOnce ? 'Reload databases' : 'Load databases');

    if (statusText) {
      statusEl.textContent = statusText;
      statusEl.className = statusTone === 'danger' ? 'gw-field__error' : 'grai-muted';
      statusEl.hidden = false;
    } else if (selected.length > 0) {
      statusEl.textContent = `${selected.length} database${selected.length === 1 ? '' : 's'} selected.`;
      statusEl.className = 'grai-muted';
      statusEl.hidden = false;
    } else if (!canDiscover()) {
      statusEl.textContent = 'Add database names below (live discovery runs in the local browser console).';
      statusEl.className = 'grai-muted';
      statusEl.hidden = false;
    } else {
      statusEl.textContent = 'Load databases from the server or add names manually.';
      statusEl.className = 'grai-muted';
      statusEl.hidden = false;
    }

    partialAlert.hidden = !(loadedOnce && discoveryComplete === false);
    searchInput.hidden = combined.length <= 8;

    const q = searchQuery.trim().toLowerCase();
    const visible = q ? combined.filter(name => name.toLowerCase().includes(q)) : combined;

    fhClearNode(listEl);
    for (const dbName of visible) {
      const label = doc.createElement('label');
      label.className = 'gw-checkbox grai-db-checkbox';
      const cb = doc.createElement('input');
      cb.className = 'gw-checkbox__input';
      cb.type = 'checkbox';
      cb.value = dbName;
      cb.checked = selectedSet.has(dbName);
      cb.setAttribute('data-db-checkbox', dbName);
      cb.addEventListener('change', () => {
        const next = new Set(getSelected());
        if (cb.checked) next.add(dbName);
        else next.delete(dbName);
        opts.onChange?.([...next]);
        render();
      });
      const ctrl = doc.createElement('span');
      ctrl.className = 'gw-checkbox__control';
      ctrl.setAttribute('aria-hidden', 'true');
      const txt = doc.createElement('span');
      txt.className = 'gw-checkbox__label gw-mono';
      txt.textContent = dbName;
      label.appendChild(cb);
      label.appendChild(ctrl);
      label.appendChild(txt);
      listEl.appendChild(label);
    }
    listEl.hidden = visible.length === 0;

    errEl.textContent = errorText;
    errEl.hidden = !errorText;
    if (errorText) manualInput.setAttribute('aria-invalid', 'true');
    else manualInput.removeAttribute('aria-invalid');
  };

  const addManual = () => {
    const raw = manualInput.value.trim();
    if (!raw) return;
    const parts = raw.split(',').map(s => s.trim()).filter(Boolean);
    const next = new Set(getSelected());
    for (const p of parts) {
      next.add(p);
      if (!discovered.includes(p)) discovered.push(p);
    }
    manualInput.value = '';
    opts.onChange?.([...next]);
    render();
  };

  const dismissConfirmation = () => {
    if (confirmation) opts.onDismissConfirmation?.(confirmation);
    confirmation = null;
  };

  // The user can edit the connection while discovery is in flight. Forget
  // results from the old settings, retaining the user's database choices.
  const resetDiscovery = () => {
    requestVersion++;
    dismissConfirmation();
    loading = false;
    loadedOnce = false;
    discoveryComplete = true;
    discovered = [];
    statusText = '';
    searchInput.value = searchQuery = '';
  };

  const invalidate = () => {
    if (destroyed || (!loading && !statusText && !loadedOnce)) return;
    resetDiscovery();
    render();
  };

  const load = async (trustHostKey = false, automatic = false) => {
    if (!canDiscover() || loading || destroyed) return;
    const type = opts.getType?.() || '';
    if (type === 'mysql' && automatic) return;
    const config = opts.getConfig?.() || {};
    if (type === 'mysql' && fhMysqlConflict(config)) {
      opts.onValidationError?.(fhValidationResult({ [FH_MYSQL_SSL]: FH_MYSQL_CONFLICT }, ['advanced']));
      return;
    }
    const version = ++requestVersion;
    const current = () => !destroyed && version === requestVersion;
    dismissConfirmation();
    loading = true;
    statusText = 'Loading databases…';
    statusTone = 'muted';
    render();

    const body = {
      type,
      env: opts.getEnv?.() || 'dev',
      config,
      secrets: opts.getSecrets?.() || {},
      trustHostKey: Boolean(trustHostKey),
    };
    const existing = opts.getExisting?.() || '';
    if (existing) body.existing = existing;
    if (automatic) body.automatic = true;

    try {
      const res = await doRequest(body);
      if (!current()) return;
      if (automatic && res?.skipped) {
        statusText = '';
        return;
      }

      if (fhIsRecord(res?.autoTrustedConfigPatch)) {
        opts.onConfigPatch?.(res.autoTrustedConfigPatch);
      }

      if (res?.ok === true) {
        loadedOnce = true;
        discovered = Array.isArray(res.databases) ? [...new Set(res.databases.map(String).filter(Boolean))] : [];
        discoveryComplete = res.discoveryComplete !== false;
        const selectedCount = getSelected().length;
        statusText = `${discovered.length} database${discovered.length === 1 ? '' : 's'} found${selectedCount ? ` · ${selectedCount} selected` : ''}.`;
        statusTone = 'muted';
      } else if (fhIsRecord(res?.needsConfirmation)) {
        statusText = res.needsConfirmation.text || 'SSH host key verification required before loading databases.';
        statusTone = 'muted';
        confirmation = res.needsConfirmation;
        opts.onNeedsConfirmation?.(confirmation, () => { if (current()) void load(true); });
      } else {
        statusText = res?.error?.message || res?.message || 'Could not load databases.';
        statusTone = 'danger';
      }
    } catch (err) {
      if (current()) {
        statusText = err?.message || 'Could not load databases.';
        statusTone = 'danger';
      }
    } finally {
      if (current()) {
        loading = false;
        render();
      }
    }
  };

  const scheduleAutoLoad = () => {
    if (mode !== 'create' || !canDiscover()) return;
    // Host and user alone can trigger an empty-password login while the
    // person is still entering MySQL or SSH credentials.
    const type = opts.getType?.() || '';
    if (type === 'mysql') return invalidate();
    const cfg = opts.getConfig?.() || {};
    const host = getByPointer(cfg, '/connection/host') || getByPointer(cfg, '/host') || getByPointer(cfg, '/connection/uri') || '';
    const user = getByPointer(cfg, '/credentials/user') || getByPointer(cfg, '/user') || '';
    const ready = typeof host === 'string' && host.trim().length > 0 && (type === 'mongodb' || (typeof user === 'string' && user.trim().length > 0));
    if (!ready) return;

    const secrets = opts.getSecrets?.() || {};
    const fp = JSON.stringify({ type, host, user, hasSecrets: Object.keys(secrets).length > 0 });
    if (fp === lastAutoFp) return;

    if (autoTimer !== null) win.clearTimeout(autoTimer);
    autoTimer = win.setTimeout(() => {
      autoTimer = null;
      lastAutoFp = fp;
      void load(false, true);
    }, autoLoadDelayMs);
  };

  const onLoadClick = () => void load(false);
  const onSearchInput = () => {
    searchQuery = searchInput.value;
    render();
  };
  const onManualAddClick = () => addManual();
  const onManualKeyDown = ev => {
    if (ev?.key === 'Enter') {
      ev.preventDefault?.();
      addManual();
    }
  };

  loadBtn.addEventListener('click', onLoadClick);
  searchInput.addEventListener('input', onSearchInput);
  manualAddBtn.addEventListener('click', onManualAddClick);
  manualInput.addEventListener('keydown', onManualKeyDown);

  migrateLegacy();
  render();

  return {
    element: root,
    path: targetPath,
    load,
    invalidate,
    scheduleAutoLoad,
    sync: () => {
      if (opts.getType?.() === 'mysql') resetDiscovery();
      migrateLegacy();
      render();
    },
    setError: msg => {
      errorText = msg || '';
      render();
    },
    destroy: () => {
      destroyed = true;
      dismissConfirmation();
      if (autoTimer !== null) win.clearTimeout(autoTimer);
      loadBtn.removeEventListener('click', onLoadClick);
      searchInput.removeEventListener('input', onSearchInput);
      manualAddBtn.removeEventListener('click', onManualAddClick);
      manualInput.removeEventListener('keydown', onManualKeyDown);
    },
  };
}

/**
 * Interactive Cloud Project Picker (`x-project-selection`) calling `POST /api/connections/projects`.
 */
export function createProjectPicker(opts = {}) {
  const win = opts.win || globalThis;
  const doc = opts.doc || win.document;
  const spec = fhIsRecord(opts.spec) ? opts.spec : { path: '/scopes' };
  const targetPath = spec.path || '/scopes';

  let projects = [];
  let loadedOnce = false;
  let discoveryComplete = true;
  let loading = false;
  let statusText = '';
  let statusTone = 'muted';
  let errorText = '';
  let destroyed = false;

  const canDiscover = () => {
    if (destroyed) return false;
    if (typeof opts.requestProjects === 'function') return true;
    return opts.transport?.mode === 'loopback' && typeof opts.transport?.requestHttp === 'function';
  };

  const doRequest = body => {
    if (typeof opts.requestProjects === 'function') return opts.requestProjects(body);
    return opts.transport.requestHttp('POST', '/api/connections/projects', body, {}, 16_000);
  };

  const getTags = () => {
    const cur = opts.getTags?.();
    return Array.isArray(cur) ? [...new Set(cur.map(v => String(v).trim()).filter(Boolean))] : [];
  };

  const root = doc.createElement('div');
  root.className = 'grai-discovery-box gw-stack gw-stack--sm';
  root.setAttribute('data-discovery-kind', 'project');
  root.setAttribute('data-discovery-path', targetPath);

  const header = doc.createElement('div');
  header.className = 'grai-row grai-row--between';
  const titleEl = doc.createElement('h3');
  titleEl.className = 'grai-section-title';
  titleEl.textContent = spec.title || opts.fieldTitle || 'Projects';
  const loadBtn = doc.createElement('button');
  loadBtn.type = 'button';
  loadBtn.className = 'gw-btn gw-btn--secondary gw-btn--sm';
  loadBtn.setAttribute('data-project-picker-action', 'load');
  loadBtn.textContent = 'Load projects';
  header.appendChild(titleEl);
  header.appendChild(loadBtn);
  root.appendChild(header);

  const statusEl = doc.createElement('p');
  statusEl.className = 'grai-muted';
  statusEl.setAttribute('data-project-picker-status', '');
  root.appendChild(statusEl);

  const selectEl = doc.createElement('select');
  selectEl.className = 'gw-select';
  selectEl.setAttribute('aria-label', 'Add discovered project');
  selectEl.setAttribute('data-project-picker-select', '');
  selectEl.hidden = true;
  root.appendChild(selectEl);

  const tagListEl = doc.createElement('div');
  tagListEl.className = 'gw-tag-list';
  tagListEl.setAttribute('data-project-picker-tags', '');
  root.appendChild(tagListEl);

  const manualRow = doc.createElement('div');
  manualRow.className = 'grai-row';
  const manualInput = doc.createElement('input');
  manualInput.type = 'text';
  manualInput.className = 'gw-input gw-input--sm gw-input--mono grai-grow';
  manualInput.placeholder = 'projects/my-project-id';
  manualInput.setAttribute('aria-label', 'Add project or scope');
  manualInput.setAttribute('data-project-picker-manual', '');
  manualInput.setAttribute('data-field-pointer', targetPath);
  const manualAddBtn = doc.createElement('button');
  manualAddBtn.type = 'button';
  manualAddBtn.className = 'gw-btn gw-btn--ghost gw-btn--sm';
  manualAddBtn.textContent = 'Add';
  manualRow.appendChild(manualInput);
  manualRow.appendChild(manualAddBtn);
  root.appendChild(manualRow);

  const errEl = doc.createElement('p');
  errEl.className = 'gw-field__error';
  errEl.setAttribute('data-field-error-for', targetPath);
  errEl.setAttribute('role', 'alert');
  errEl.hidden = true;
  root.appendChild(errEl);

  const render = () => {
    const tags = getTags();

    loadBtn.disabled = loading || !canDiscover();
    loadBtn.setAttribute('aria-busy', String(loading));
    loadBtn.textContent = loading ? 'Loading…' : (loadedOnce ? 'Reload projects' : 'Load projects');

    statusEl.textContent = statusText || (tags.length
      ? `${tags.length} scope${tags.length === 1 ? '' : 's'} selected.`
      : 'Load Google Cloud projects or enter scopes (projects/…, folders/…, organizations/…).');
    statusEl.className = statusTone === 'danger' ? 'gw-field__error' : 'grai-muted';

    fhClearNode(selectEl);
    const placeholderOpt = doc.createElement('option');
    placeholderOpt.value = '';
    placeholderOpt.textContent = 'Choose a project to add…';
    selectEl.appendChild(placeholderOpt);
    for (const p of projects) {
      const opt = doc.createElement('option');
      const scopeVal = p.projectId.startsWith('projects/') ? p.projectId : `projects/${p.projectId}`;
      opt.value = scopeVal;
      opt.textContent = p.displayName && p.displayName !== p.projectId
        ? `${p.displayName} (${p.projectId})`
        : p.projectId;
      selectEl.appendChild(opt);
    }
    selectEl.value = '';
    selectEl.hidden = projects.length === 0;

    fhClearNode(tagListEl);
    for (const tag of tags) {
      const span = doc.createElement('span');
      span.className = 'gw-tag gw-tag--mono';
      const lbl = doc.createElement('span');
      lbl.className = 'gw-tag__label';
      lbl.textContent = tag;
      const rm = doc.createElement('button');
      rm.type = 'button';
      rm.className = 'gw-tag__remove';
      rm.setAttribute('aria-label', `Remove ${tag}`);
      rm.textContent = '×';
      rm.addEventListener('click', () => {
        opts.onChange?.(getTags().filter(t => t !== tag));
        render();
      });
      span.appendChild(lbl);
      span.appendChild(rm);
      tagListEl.appendChild(span);
    }
    tagListEl.hidden = tags.length === 0;

    errEl.textContent = errorText;
    errEl.hidden = !errorText;
    if (errorText) manualInput.setAttribute('aria-invalid', 'true');
    else manualInput.removeAttribute('aria-invalid');
  };

  const addTag = raw => {
    const val = String(raw || '').trim();
    if (!val) return;
    const next = [...new Set([...getTags(), val])];
    opts.onChange?.(next);
    render();
  };

  const load = async () => {
    if (!canDiscover() || loading || destroyed) return;
    loading = true;
    statusText = 'Loading projects…';
    statusTone = 'muted';
    render();

    const body = {
      type: opts.getType?.() || '',
      env: opts.getEnv?.() || 'dev',
      config: opts.getConfig?.() || {},
      secrets: opts.getSecrets?.() || {},
    };
    const existing = opts.getExisting?.() || '';
    if (existing) body.existing = existing;

    try {
      const res = await doRequest(body);
      if (destroyed) return;
      if (res?.ok === true) {
        loadedOnce = true;
        discoveryComplete = res.discoveryComplete !== false;
        projects = Array.isArray(res.projects)
          ? res.projects.filter(p => fhIsRecord(p) && typeof p.projectId === 'string' && p.projectId.trim())
          : [];
        statusText = `${projects.length} project${projects.length === 1 ? '' : 's'} found${discoveryComplete ? '' : ' (partial list)'}.`;
        statusTone = 'muted';
      } else {
        statusText = res?.error?.message || res?.message || 'Could not load projects.';
        statusTone = 'danger';
      }
    } catch (err) {
      if (!destroyed) {
        statusText = err?.message || 'Could not load projects.';
        statusTone = 'danger';
      }
    } finally {
      loading = false;
      if (!destroyed) render();
    }
  };

  const onLoadClick = () => void load();
  const onSelectChange = () => {
    if (selectEl.value) {
      addTag(selectEl.value);
      selectEl.value = '';
    }
  };
  const onManualAdd = () => {
    addTag(manualInput.value);
    manualInput.value = '';
  };
  const onManualKeyDown = ev => {
    if (ev?.key === 'Enter') {
      ev.preventDefault?.();
      onManualAdd();
    }
  };

  loadBtn.addEventListener('click', onLoadClick);
  selectEl.addEventListener('change', onSelectChange);
  manualAddBtn.addEventListener('click', onManualAdd);
  manualInput.addEventListener('keydown', onManualKeyDown);

  render();

  return {
    element: root,
    path: targetPath,
    load,
    sync: render,
    setError: msg => {
      errorText = msg || '';
      render();
    },
    destroy: () => {
      destroyed = true;
      loadBtn.removeEventListener('click', onLoadClick);
      selectEl.removeEventListener('change', onSelectChange);
      manualAddBtn.removeEventListener('click', onManualAdd);
      manualInput.removeEventListener('keydown', onManualKeyDown);
    },
  };
}

/**
 * Interactive Remote File Browser (`x-file-selection`) calling `POST /api/connections/browse-files`.
 */
export function createFileBrowser(opts = {}) {
  const win = opts.win || globalThis;
  const doc = opts.doc || win.document;
  const spec = fhIsRecord(opts.spec) ? opts.spec : { rootPath: '/logs/root', path: '/logs/allowedFiles' };
  const rootPathPtr = spec.rootPath || '/logs/root';
  const filesPathPtr = spec.path || '/logs/allowedFiles';

  let browsedPath = '';
  let parentPath = '';
  let entries = [];
  let truncated = false;
  let loading = false;
  let statusText = '';
  let statusTone = 'muted';
  let rootErrorText = '';
  let filesErrorText = '';
  let destroyed = false;

  const canBrowse = () => {
    if (destroyed) return false;
    if (typeof opts.requestBrowse === 'function') return true;
    return opts.transport?.mode === 'loopback' && typeof opts.transport?.requestHttp === 'function';
  };

  const doRequest = body => {
    if (typeof opts.requestBrowse === 'function') return opts.requestBrowse(body);
    return opts.transport.requestHttp('POST', '/api/connections/browse-files', body, {}, 16_000);
  };

  const getRootFolder = () => {
    const v = opts.getRootPath?.();
    return typeof v === 'string' ? v.trim() : '';
  };
  const getAllowedFiles = () => {
    const v = opts.getAllowedFiles?.();
    return Array.isArray(v) ? [...new Set(v.map(s => String(s).trim()).filter(Boolean))] : [];
  };

  const normalizeFolder = p => {
    const trimmed = String(p || '').trim();
    if (!trimmed) return '';
    return trimmed === '/' ? '/' : trimmed.replace(/\/+$/, '');
  };

  const toRelativePath = (fullPath, rootFolder) => {
    const normRoot = normalizeFolder(rootFolder);
    const cleanFull = String(fullPath || '').trim();
    if (!normRoot) return cleanFull.replace(/^\/+/, '');
    if (normRoot === '/') return cleanFull.replace(/^\/+/, '');
    if (cleanFull.startsWith(`${normRoot}/`)) return cleanFull.slice(normRoot.length + 1);
    return cleanFull.replace(/^\/+/, '');
  };

  const root = doc.createElement('div');
  root.className = 'grai-discovery-box gw-stack gw-stack--sm';
  root.setAttribute('data-discovery-kind', 'file');
  root.setAttribute('data-discovery-path', filesPathPtr);

  const titleEl = doc.createElement('h3');
  titleEl.className = 'grai-section-title';
  titleEl.textContent = spec.title || 'Remote log files';
  if (spec.required) {
    const req = doc.createElement('span');
    req.className = 'gw-field__required';
    req.textContent = ' Required';
    titleEl.appendChild(req);
  }
  root.appendChild(titleEl);

  const pathRow = doc.createElement('div');
  pathRow.className = 'grai-row';
  const pathInput = doc.createElement('input');
  pathInput.type = 'text';
  pathInput.className = 'gw-input gw-input--mono grai-grow';
  pathInput.placeholder = '/var/log';
  pathInput.value = getRootFolder() || '/var/log';
  pathInput.setAttribute('aria-label', 'Remote log folder path');
  pathInput.setAttribute('data-file-browser-path', '');
  pathInput.setAttribute('data-field-pointer', rootPathPtr);
  const browseBtn = doc.createElement('button');
  browseBtn.type = 'button';
  browseBtn.className = 'gw-btn gw-btn--secondary gw-btn--sm';
  browseBtn.setAttribute('data-file-browser-action', 'browse');
  browseBtn.textContent = 'Browse folders';
  pathRow.appendChild(pathInput);
  pathRow.appendChild(browseBtn);
  root.appendChild(pathRow);

  const rootErrEl = doc.createElement('p');
  rootErrEl.className = 'gw-field__error';
  rootErrEl.setAttribute('data-field-error-for', rootPathPtr);
  rootErrEl.setAttribute('role', 'alert');
  rootErrEl.hidden = true;
  root.appendChild(rootErrEl);

  const statusEl = doc.createElement('p');
  statusEl.className = 'grai-muted';
  statusEl.setAttribute('data-file-browser-status', '');
  root.appendChild(statusEl);

  const toolbar = doc.createElement('div');
  toolbar.className = 'grai-row grai-row--between grai-file-toolbar';
  toolbar.setAttribute('data-file-browser-toolbar', '');
  toolbar.hidden = true;
  const parentBtn = doc.createElement('button');
  parentBtn.type = 'button';
  parentBtn.className = 'gw-btn gw-btn--ghost gw-btn--sm';
  parentBtn.setAttribute('data-file-browser-action', 'parent');
  parentBtn.textContent = 'Parent folder';
  const currentPathEl = doc.createElement('code');
  currentPathEl.className = 'gw-mono grai-grow';
  currentPathEl.setAttribute('data-file-browser-current-path', '');
  const useFolderBtn = doc.createElement('button');
  useFolderBtn.type = 'button';
  useFolderBtn.className = 'gw-btn gw-btn--secondary gw-btn--sm';
  useFolderBtn.setAttribute('data-file-browser-action', 'use-folder');
  useFolderBtn.textContent = 'Use this log folder';
  toolbar.appendChild(parentBtn);
  toolbar.appendChild(currentPathEl);
  toolbar.appendChild(useFolderBtn);
  root.appendChild(toolbar);

  const tableWrap = doc.createElement('div');
  tableWrap.className = 'gw-table-wrap grai-file-table-wrap';
  tableWrap.hidden = true;
  const table = doc.createElement('table');
  table.className = 'gw-table gw-table--dense';
  const thead = doc.createElement('thead');
  const headRow = doc.createElement('tr');
  for (const col of ['Name', 'Size', 'Allow read']) {
    const th = doc.createElement('th');
    th.setAttribute('scope', 'col');
    th.textContent = col;
    headRow.appendChild(th);
  }
  thead.appendChild(headRow);
  const tbody = doc.createElement('tbody');
  tbody.setAttribute('data-file-browser-entries', '');
  table.appendChild(thead);
  table.appendChild(tbody);
  tableWrap.appendChild(table);
  root.appendChild(tableWrap);

  const tagListEl = doc.createElement('div');
  tagListEl.className = 'gw-tag-list';
  tagListEl.setAttribute('data-file-browser-tags', '');
  root.appendChild(tagListEl);

  const manualFileRow = doc.createElement('div');
  manualFileRow.className = 'grai-row';
  const manualFileInput = doc.createElement('input');
  manualFileInput.type = 'text';
  manualFileInput.className = 'gw-input gw-input--sm gw-input--mono grai-grow';
  manualFileInput.placeholder = 'Add relative log file (e.g. nginx/access.log)…';
  manualFileInput.setAttribute('aria-label', 'Add allowed relative log file');
  manualFileInput.setAttribute('data-field-pointer', filesPathPtr);
  const manualFileBtn = doc.createElement('button');
  manualFileBtn.type = 'button';
  manualFileBtn.className = 'gw-btn gw-btn--ghost gw-btn--sm';
  manualFileBtn.textContent = 'Add file';
  manualFileRow.appendChild(manualFileInput);
  manualFileRow.appendChild(manualFileBtn);
  root.appendChild(manualFileRow);

  const filesErrEl = doc.createElement('p');
  filesErrEl.className = 'gw-field__error';
  filesErrEl.setAttribute('data-field-error-for', filesPathPtr);
  filesErrEl.setAttribute('role', 'alert');
  filesErrEl.hidden = true;
  root.appendChild(filesErrEl);

  const render = () => {
    const rootFolder = getRootFolder();
    const allowed = getAllowedFiles();
    const allowedSet = new Set(allowed);

    browseBtn.disabled = loading || !canBrowse();
    browseBtn.textContent = loading ? 'Browsing…' : 'Browse folders';

    statusEl.textContent = statusText || (rootFolder
      ? `Log folder: ${rootFolder} · ${allowed.length} file${allowed.length === 1 ? '' : 's'} allowed.`
      : 'Enter an absolute folder starting with / and click Browse folders.');
    statusEl.className = statusTone === 'danger' ? 'gw-field__error' : 'grai-muted';

    toolbar.hidden = !browsedPath;
    if (browsedPath) {
      currentPathEl.textContent = browsedPath;
      parentBtn.disabled = loading || !parentPath || browsedPath === '/';
      useFolderBtn.disabled = loading;
    }

    fhClearNode(tbody);
    for (const entry of entries) {
      const tr = doc.createElement('tr');
      const nameTd = doc.createElement('td');
      const isDir = entry.type === 'dir' || entry.type === 'directory';
      if (isDir) {
        const dirBtn = doc.createElement('button');
        dirBtn.type = 'button';
        dirBtn.className = 'gw-btn gw-btn--link gw-mono';
        dirBtn.setAttribute('data-file-browser-dir', entry.path || `${browsedPath}/${entry.name}`);
        dirBtn.textContent = `${entry.name}/`;
        dirBtn.addEventListener('click', () => {
          const next = entry.path || `${normalizeFolder(browsedPath)}/${entry.name}`;
          pathInput.value = next;
          void browse(next, false);
        });
        nameTd.appendChild(dirBtn);
      } else {
        const span = doc.createElement('span');
        span.className = 'gw-mono';
        span.textContent = entry.name;
        nameTd.appendChild(span);
      }
      tr.appendChild(nameTd);

      const sizeTd = doc.createElement('td');
      sizeTd.className = 'gw-table__cell--num grai-muted';
      sizeTd.textContent = isDir ? 'Folder' : fhFormatBytes(entry.size);
      tr.appendChild(sizeTd);

      const allowTd = doc.createElement('td');
      if (!isDir) {
        const effectiveRoot = rootFolder || browsedPath;
        const rel = toRelativePath(entry.path || `${normalizeFolder(browsedPath)}/${entry.name}`, effectiveRoot);
        const cbLabel = doc.createElement('label');
        cbLabel.className = 'gw-checkbox';
        const cb = doc.createElement('input');
        cb.type = 'checkbox';
        cb.className = 'gw-checkbox__input';
        cb.checked = allowedSet.has(rel);
        cb.setAttribute('data-file-browser-check', rel);
        cb.addEventListener('change', () => {
          let activeRoot = getRootFolder();
          if (!activeRoot && browsedPath) {
            activeRoot = browsedPath;
            opts.onRootChange?.(activeRoot);
          }
          const relPath = toRelativePath(entry.path || `${normalizeFolder(browsedPath)}/${entry.name}`, activeRoot);
          const next = new Set(getAllowedFiles());
          if (cb.checked) next.add(relPath);
          else next.delete(relPath);
          opts.onFilesChange?.([...next]);
          render();
        });
        const ctrl = doc.createElement('span');
        ctrl.className = 'gw-checkbox__control';
        ctrl.setAttribute('aria-hidden', 'true');
        const txt = doc.createElement('span');
        txt.className = 'gw-checkbox__label';
        txt.textContent = 'Allow read';
        cbLabel.appendChild(cb);
        cbLabel.appendChild(ctrl);
        cbLabel.appendChild(txt);
        allowTd.appendChild(cbLabel);
      }
      tr.appendChild(allowTd);
      tbody.appendChild(tr);
    }
    tableWrap.hidden = entries.length === 0;

    fhClearNode(tagListEl);
    for (const relFile of allowed) {
      const span = doc.createElement('span');
      span.className = 'gw-tag gw-tag--mono';
      const lbl = doc.createElement('span');
      lbl.className = 'gw-tag__label';
      lbl.textContent = relFile;
      const rm = doc.createElement('button');
      rm.type = 'button';
      rm.className = 'gw-tag__remove';
      rm.setAttribute('aria-label', `Remove ${relFile}`);
      rm.textContent = '×';
      rm.addEventListener('click', () => {
        opts.onFilesChange?.(getAllowedFiles().filter(f => f !== relFile));
        render();
      });
      span.appendChild(lbl);
      span.appendChild(rm);
      tagListEl.appendChild(span);
    }
    tagListEl.hidden = allowed.length === 0;

    rootErrEl.textContent = rootErrorText;
    rootErrEl.hidden = !rootErrorText;
    if (rootErrorText) pathInput.setAttribute('aria-invalid', 'true');
    else pathInput.removeAttribute('aria-invalid');

    filesErrEl.textContent = filesErrorText;
    filesErrEl.hidden = !filesErrorText;
    if (filesErrorText) manualFileInput.setAttribute('aria-invalid', 'true');
    else manualFileInput.removeAttribute('aria-invalid');
  };

  const browse = async (targetDir, trustHostKey = false) => {
    const cleanPath = String(targetDir ?? pathInput.value).trim();
    if (!cleanPath.startsWith('/')) {
      statusText = 'Remote path must start with "/".';
      statusTone = 'danger';
      render();
      return;
    }
    if (!canBrowse() || loading || destroyed) return;
    loading = true;
    statusText = `Browsing ${cleanPath}…`;
    statusTone = 'muted';
    render();

    const body = {
      type: opts.getType?.() || '',
      env: opts.getEnv?.() || 'dev',
      config: opts.getConfig?.() || {},
      secrets: opts.getSecrets?.() || {},
      path: cleanPath,
      trustHostKey: Boolean(trustHostKey),
    };
    const existing = opts.getExisting?.() || '';
    if (existing) body.existing = existing;

    try {
      const res = await doRequest(body);
      if (destroyed) return;
      if (fhIsRecord(res?.autoTrustedConfigPatch)) {
        opts.onConfigPatch?.(res.autoTrustedConfigPatch);
      }
      if (res?.ok === true) {
        browsedPath = res.path || cleanPath;
        parentPath = res.parent || '';
        entries = Array.isArray(res.entries) ? res.entries : [];
        truncated = Boolean(res.truncated);
        pathInput.value = browsedPath;
        statusText = `${entries.length} item${entries.length === 1 ? '' : 's'} in ${browsedPath}${truncated ? ' (truncated)' : ''}.`;
        statusTone = 'muted';
      } else if (fhIsRecord(res?.needsConfirmation)) {
        statusText = res.needsConfirmation.text || 'SSH host key verification required before browsing files.';
        statusTone = 'muted';
        opts.onNeedsConfirmation?.(res.needsConfirmation, () => void browse(cleanPath, true));
      } else {
        statusText = res?.error?.message || res?.message || 'Could not browse remote folder.';
        statusTone = 'danger';
      }
    } catch (err) {
      if (!destroyed) {
        statusText = err?.message || 'Could not browse remote folder.';
        statusTone = 'danger';
      }
    } finally {
      loading = false;
      if (!destroyed) render();
    }
  };

  const onPathInput = () => {
    const val = pathInput.value.trim();
    opts.onRootChange?.(val);
  };
  const onBrowseClick = () => void browse(pathInput.value, false);
  const onParentClick = () => {
    if (parentPath) {
      pathInput.value = parentPath;
      void browse(parentPath, false);
    }
  };
  const onUseFolderClick = () => {
    if (!browsedPath) return;
    opts.onRootChange?.(browsedPath);
    pathInput.value = browsedPath;
    statusText = `Using ${browsedPath} as the remote log folder.`;
    statusTone = 'muted';
    render();
  };
  const onAddManualFile = () => {
    const rel = manualFileInput.value.trim().replace(/^\/+/, '');
    if (!rel) return;
    opts.onFilesChange?.([...new Set([...getAllowedFiles(), rel])]);
    manualFileInput.value = '';
    render();
  };

  pathInput.addEventListener('input', onPathInput);
  browseBtn.addEventListener('click', onBrowseClick);
  parentBtn.addEventListener('click', onParentClick);
  useFolderBtn.addEventListener('click', onUseFolderClick);
  manualFileBtn.addEventListener('click', onAddManualFile);

  render();

  return {
    element: root,
    rootPath: rootPathPtr,
    path: filesPathPtr,
    browse,
    sync: () => {
      const rf = getRootFolder();
      if (rf && pathInput.value !== rf) pathInput.value = rf;
      render();
    },
    setError: (ptr, msg) => {
      if (ptr === rootPathPtr) rootErrorText = msg || '';
      else filesErrorText = msg || '';
      render();
    },
    destroy: () => {
      destroyed = true;
      pathInput.removeEventListener('input', onPathInput);
      browseBtn.removeEventListener('click', onBrowseClick);
      parentBtn.removeEventListener('click', onParentClick);
      useFolderBtn.removeEventListener('click', onUseFolderClick);
      manualFileBtn.removeEventListener('click', onAddManualFile);
    },
  };
}

// ── E. Full Client-Side Schema Validators & Environment Rules ───────────────────────────────────

export function isEnvForbidden(prop, env, value) {
  if (!fhIsRecord(prop)) return { forbidden: false, reason: null };
  const normEnv = String(env || 'dev').toLowerCase();
  const title = prop.title || 'This setting';

  if (Array.isArray(prop['x-forbidden-env']) && prop['x-forbidden-env'].map(e => String(e).toLowerCase()).includes(normEnv)) {
    const isTruthy = value === undefined ? true : (typeof value === 'boolean' ? value === true : !fhIsEmptyVal(value));
    if (isTruthy) {
      return { forbidden: true, reason: `${title} isn't allowed on ${normEnv}.` };
    }
  }

  if (fhIsRecord(prop['x-forbidden-env-values'])) {
    const list = prop['x-forbidden-env-values'][normEnv];
    if (Array.isArray(list) && value !== undefined && list.includes(value)) {
      return { forbidden: true, reason: `${title} isn't allowed on ${normEnv}.` };
    }
  }

  return { forbidden: false, reason: null };
}

/**
 * Update untouched fields in a `Map<pointer, value>` to `x-env-default[env]` (or `default`)
 * and enforce `x-forbidden-env` locks when switching environments (`dev`/`stage`/`prod`).
 */
export function applyEnvDefaultsToMap(schema, valuesMap, env, dirtyFields = null) {
  const normEnv = String(env || 'dev').toLowerCase();
  const dirty = dirtyFields instanceof Set
    ? dirtyFields
    : new Set(Array.isArray(dirtyFields) ? dirtyFields : []);
  const changedPointers = [];
  const lockedPointers = [];

  if (!fhIsRecord(schema) || !(valuesMap instanceof Map)) {
    return { changedPointers, lockedPointers };
  }

  const fields = compileFormSchemaFields(schema, normEnv, [], valuesMap);
  for (const field of fields) {
    if (field.secret) continue;
    const cur = valuesMap.get(field.pointer);
    const isDirty = dirty.has(field.pointer);

    // Move untouched fields to x-env-default[env] (or back to schema default).
    if (!isDirty && field.envDefaults) {
      const targetVal = Object.hasOwn(field.envDefaults, normEnv) ? field.envDefaults[normEnv] : field.rawDefault;
      if (targetVal !== undefined && cur !== targetVal) {
        valuesMap.set(field.pointer, Array.isArray(targetVal) ? [...targetVal] : targetVal);
        changedPointers.push(field.pointer);
      }
    }

    // Enforce x-forbidden-env locks (e.g. boolean skip-TLS forced false on prod).
    if (field.forbiddenEnv) {
      lockedPointers.push(field.pointer);
      if (field.type === 'boolean' && valuesMap.get(field.pointer) === true) {
        valuesMap.set(field.pointer, false);
        changedPointers.push(field.pointer);
      }
    }

    // If an untouched enum value is forbidden on the target env, move it to default!
    if (!isDirty && field.forbiddenValuesForEnv.length > 0) {
      const activeVal = valuesMap.get(field.pointer);
      if (field.forbiddenValuesForEnv.includes(activeVal) && field.defaultValue !== undefined && !field.forbiddenValuesForEnv.includes(field.defaultValue)) {
        valuesMap.set(field.pointer, field.defaultValue);
        changedPointers.push(field.pointer);
      }
    }
  }

  return { changedPointers, lockedPointers };
}

/**
 * Pure object variant of `applyEnvDefaults`: returns a new config object with `x-env-default`
 * applied to untouched fields and `x-forbidden-env` locks enforced.
 */
export function applyEnvDefaults(schema, config, env, dirtyFields = null) {
  const map = new Map();
  if (config instanceof Map) {
    for (const [k, v] of config.entries()) map.set(k, Array.isArray(v) ? [...v] : v);
    applyEnvDefaultsToMap(schema, map, env, dirtyFields);
    return map;
  }
  const cloned = fhIsRecord(config) ? fhCloneDeep(config) : {};
  flattenConfigToMap(map, cloned);
  applyEnvDefaultsToMap(schema, map, env, dirtyFields);
  return valuesMapToConfig(map);
}

function fhFormatUnitValue(num, unit) {
  return unit ? `${num} ${unit}` : String(num);
}

function fhIsNonReferableField(field) {
  if (!field) return false;
  if (FH_NON_REFERABLE_KEYS.has(String(field.key || '').toLowerCase())) return true;
  if (field.filePicker || field.localPath || field.personOnly) return true;
  return false;
}

function fhHasSecretStoreScheme(val) {
  if (typeof val === 'string') return FH_SECRET_STORE_SCHEME_RE.test(val.trim());
  if (Array.isArray(val)) return val.some(item => typeof item === 'string' && FH_SECRET_STORE_SCHEME_RE.test(item.trim()));
  return false;
}

function fhIsSecretPopulated(pointer, secretState, storedSecrets) {
  const st = secretState instanceof Map
    ? secretState.get(pointer)
    : (fhIsRecord(secretState) ? secretState[pointer] : null);

  const hasStored = storedSecrets instanceof Map
    ? storedSecrets.has(pointer)
    : (storedSecrets instanceof Set ? storedSecrets.has(pointer) : false);

  if (st) {
    if (st.state === 'stored' && hasStored) return true;
    const src = st.source || 'direct';
    if (src === 'direct') return typeof st.value === 'string' && st.value.length > 0;
    if (src === 'file') return typeof st.path === 'string' && st.path.trim().length > 0;
    if (src === 'env' || src === 'store') return typeof st.ref === 'string' && st.ref.trim().length > 0;
  }
  return hasStored;
}

function fhReadFieldValue(values, pointer) {
  if (values instanceof Map) return values.get(pointer);
  if (fhIsRecord(values)) {
    if (Object.hasOwn(values, pointer)) return values[pointer];
    return getByPointer(values, pointer);
  }
  return undefined;
}

/**
 * Validate all visible schema fields + environment rules + non-referable target rules.
 *
 * Returns `{ valid, errorsByPointer, firstError, firstInvalidPointer, collapsedSectionsToExpand }`.
 */
export function validateSchemaFields({
  schema = null,
  fields = null,
  values = new Map(),
  config = null,
  secretState = null,
  storedSecrets = null,
  secretFields = [],
  env = 'dev',
  mode = 'create',
} = {}) {
  const normEnv = String(env || 'dev').toLowerCase();
  const effectiveValues = config !== null && !(values instanceof Map && values.size > 0) ? config : values;
  const compiled = Array.isArray(fields) && fields.length > 0
    ? fields
    : (fhIsRecord(schema) ? compileFormSchemaFields(schema, normEnv, secretFields, effectiveValues) : []);

  const errorsByPointer = {};
  const collapsedSet = new Set();
  const recordError = (pointer, message, field = null) => {
    if (!pointer || !message || Object.hasOwn(errorsByPointer, pointer)) return;
    errorsByPointer[pointer] = message;
    if (field) {
      if (field.optionalSectionRoot) collapsedSet.add(field.optionalSectionRoot);
      else if (field.advanced || field.sectionKey === 'advanced') collapsedSet.add('advanced');
      else if (field.sectionCollapsed && field.sectionKey) collapsedSet.add(field.sectionKey);
    }
  };

  if (fhMysqlConflict(effectiveValues)) {
    recordError(FH_MYSQL_SSL, FH_MYSQL_CONFLICT, compiled.find(f => f.pointer === FH_MYSQL_SSL));
  }

  // Inactive optional host sections (empty sshTunnel.host / jump.host) are omitted & never required!
  const inactiveOptionalRoots = new Set();
  for (const rootKey of FH_OPTIONAL_HOST_SECTIONS) {
    const hv = fhReadFieldValue(effectiveValues, `/${rootKey}/host`);
    if (typeof hv !== 'string' || hv.trim() === '') {
      inactiveOptionalRoots.add(rootKey);
    }
  }

  // Validate discovery selection requirements when declared on schema
  if (fhIsRecord(schema?.['x-database-selection'])) {
    const dbSel = schema['x-database-selection'];
    if (dbSel.required && typeof dbSel.path === 'string') {
      const dbs = fhReadFieldValue(effectiveValues, dbSel.path);
      const legacy = typeof dbSel.legacyPath === 'string' ? fhReadFieldValue(effectiveValues, dbSel.legacyPath) : '';
      const hasAny = (Array.isArray(dbs) && dbs.filter(s => String(s).trim()).length > 0)
        || (typeof legacy === 'string' && legacy.trim().length > 0);
      if (!hasAny) {
        recordError(dbSel.path, 'Choose at least one database.');
      }
    }
  }

  if (fhIsRecord(schema?.['x-file-selection'])) {
    const fileSel = schema['x-file-selection'];
    if (fileSel.required) {
      if (typeof fileSel.rootPath === 'string') {
        const rf = fhReadFieldValue(effectiveValues, fileSel.rootPath);
        if (typeof rf !== 'string' || !rf.trim()) {
          recordError(fileSel.rootPath, 'Choose a remote log folder.');
        } else if (!rf.trim().startsWith('/')) {
          recordError(fileSel.rootPath, 'Remote log folder must be an absolute path starting with "/".');
        }
      }
      if (typeof fileSel.path === 'string') {
        const files = fhReadFieldValue(effectiveValues, fileSel.path);
        if (!Array.isArray(files) || files.filter(s => String(s).trim()).length === 0) {
          recordError(fileSel.path, 'Allow at least one log file.');
        }
      }
    }
  }

  for (const field of compiled) {
    if (field.optionalSectionRoot && inactiveOptionalRoots.has(field.optionalSectionRoot)) {
      continue;
    }

    if (field.secret) {
      if (mode !== 'edit' && field.required && !fhIsSecretPopulated(field.pointer, secretState, storedSecrets)) {
        recordError(field.pointer, `Enter ${field.title}.`, field);
      }
      continue;
    }

    const val = fhReadFieldValue(effectiveValues, field.pointer);
    const isEmpty = fhIsEmptyVal(val);

    // 1. x-forbidden-env / x-forbidden-env-values check
    const envCheck = isEnvForbidden(field.rawProp || {
      title: field.title,
      'x-forbidden-env': field.forbiddenEnvList,
      'x-forbidden-env-values': field.forbiddenEnvValues,
    }, normEnv, val);
    if (envCheck.forbidden) {
      recordError(field.pointer, envCheck.reason, field);
      continue;
    }

    // 2. Required check
    if (isEmpty) {
      if (field.required) {
        recordError(field.pointer, `Enter ${field.title}.`, field);
      }
      continue;
    }

    // 3. Non-referable target keys rejecting secret-store URI schemes
    if (fhIsNonReferableField(field) && fhHasSecretStoreScheme(val)) {
      recordError(
        field.pointer,
        `${field.title} cannot use a secret store reference (vault://, gcp-sm://, aws-sm://, azure-kv://). Enter the value directly.`,
        field,
      );
      continue;
    }

    // 4. Enum check
    if (Array.isArray(field.options) && field.options.length > 0) {
      const allowedVals = field.options.map(o => o.value);
      if (!allowedVals.includes(val)) {
        recordError(field.pointer, `Choose a valid option for ${field.title}.`, field);
      }
      continue;
    }

    // 5. Numbers / integers
    if (field.type === 'integer' || field.type === 'number') {
      const num = typeof val === 'number' ? val : Number(String(val).trim());
      if (!Number.isFinite(num)) {
        recordError(field.pointer, `${field.title} must be a number.`, field);
        continue;
      }
      if (field.type === 'integer' && !Number.isInteger(num)) {
        recordError(field.pointer, `${field.title} must be a whole number.`, field);
        continue;
      }
      const hasMin = typeof field.minimum === 'number';
      const hasMax = typeof field.maximum === 'number';
      if ((hasMin && num < field.minimum) || (hasMax && num > field.maximum)) {
        if (hasMin && hasMax) {
          recordError(
            field.pointer,
            `${field.title} must be between ${fhFormatUnitValue(field.minimum, field.unit)} and ${fhFormatUnitValue(field.maximum, field.unit)}.`,
            field,
          );
        } else if (hasMin) {
          recordError(field.pointer, `${field.title} must be at least ${fhFormatUnitValue(field.minimum, field.unit)}.`, field);
        } else {
          recordError(field.pointer, `${field.title} must be at most ${fhFormatUnitValue(field.maximum, field.unit)}.`, field);
        }
      }
      continue;
    }

    // 6. Tags / arrays
    if (field.type === 'array') {
      if (!Array.isArray(val)) {
        recordError(field.pointer, `${field.title} must be a list.`, field);
        continue;
      }
      if (typeof field.minItems === 'number' && val.length < field.minItems) {
        recordError(field.pointer, `${field.title} requires at least ${field.minItems} item${field.minItems === 1 ? '' : 's'}.`, field);
        continue;
      }
      if (typeof field.maxItems === 'number' && val.length > field.maxItems) {
        recordError(field.pointer, `${field.title} allows at most ${field.maxItems} items.`, field);
        continue;
      }
      if (field.uniqueItems) {
        const seen = new Set();
        let dup = null;
        for (const item of val) {
          const k = String(item);
          if (seen.has(k)) { dup = k; break; }
          seen.add(k);
        }
        if (dup !== null) {
          recordError(field.pointer, `${field.title} contains duplicate entry "${dup}".`, field);
          continue;
        }
      }
      if (fhIsRecord(field.items)) {
        let itemErr = null;
        let itemRe = null;
        if (typeof field.items.pattern === 'string') {
          try { itemRe = new RegExp(field.items.pattern, 'u'); } catch { itemRe = null; }
        }
        for (const item of val) {
          if (field.items.type === 'integer' || field.items.type === 'number') {
            const n = typeof item === 'number' ? item : Number(String(item).trim());
            if (!Number.isFinite(n) || (field.items.type === 'integer' && !Number.isInteger(n))) {
              itemErr = `Every entry in ${field.title} must be a whole number.`;
              break;
            }
            if ((typeof field.items.minimum === 'number' && n < field.items.minimum)
                || (typeof field.items.maximum === 'number' && n > field.items.maximum)) {
              itemErr = `Entries in ${field.title} must be between ${field.items.minimum ?? '-∞'} and ${field.items.maximum ?? '∞'}.`;
              break;
            }
          } else {
            const s = String(item);
            if (typeof field.items.minLength === 'number' && s.length < field.items.minLength) {
              itemErr = `Each entry in ${field.title} must be at least ${field.items.minLength} characters.`;
              break;
            }
            if (typeof field.items.maxLength === 'number' && s.length > field.items.maxLength) {
              itemErr = `Each entry in ${field.title} must be at most ${field.items.maxLength} characters.`;
              break;
            }
            if (itemRe && !itemRe.test(s)) {
              itemErr = `Invalid entry "${s}" in ${field.title}.`;
              break;
            }
          }
        }
        if (itemErr) recordError(field.pointer, itemErr, field);
      }
      continue;
    }

    // 7. Strings (minLength, maxLength, pattern, json widget syntax)
    if (typeof val === 'string') {
      if (typeof field.minLength === 'number' && val.length < field.minLength) {
        recordError(field.pointer, `${field.title} must be at least ${field.minLength} characters.`, field);
        continue;
      }
      if (typeof field.maxLength === 'number' && val.length > field.maxLength) {
        recordError(field.pointer, `${field.title} must be at most ${field.maxLength} characters.`, field);
        continue;
      }
      if (field.pattern) {
        try {
          const re = new RegExp(field.pattern, 'u');
          if (!re.test(val)) {
            const ex = typeof field.examples?.[0] === 'string' ? `, for example ${field.examples[0]}` : '';
            recordError(field.pointer, `${field.title} has an invalid format${ex}.`, field);
            continue;
          }
        } catch {
          // Ignore uncompilable schema regex gracefully.
        }
      }
      if (field.widget === 'json' || field.language === 'json') {
        try {
          JSON.parse(val);
        } catch {
          recordError(field.pointer, `${field.title} must be valid JSON.`, field);
        }
      }
    }
  }

  return fhValidationResult(errorsByPointer, collapsedSet);
}

function fhValidationResult(errorsByPointer, collapsedSet) {
  const invalidPointers = Object.keys(errorsByPointer);
  const firstInvalidPointer = invalidPointers[0] || null;
  const firstError = firstInvalidPointer ? errorsByPointer[firstInvalidPointer] : null;

  return {
    valid: invalidPointers.length === 0,
    errorsByPointer,
    firstError,
    firstInvalidPointer,
    collapsedSectionsToExpand: [...collapsedSet],
  };
}

// ── Public Namespace Export (Browser + ESM + CommonJS) ──────────────────────────────────────────

export const GraiFormHelpers = Object.freeze({
  CONNECTION_NAME_SLUG_RE,
  escapeJsonPointer,
  pointerOfPath,
  parseJsonPointer,
  getByPointer,
  setByPointer,
  deleteByPointer,
  valuesMapToConfig,
  flattenConfigToMap,
  isSchemaSecretField,
  getDiscoveryOwnedPointers,
  renderSshFields,
  revealSshErrors,
  appendPathInput,
  passwordControl,
  compileFormSchemaFields,
  parseConnectionString,
  connectionUrlPlaceholder,
  supportsConnectionUrlPaste,
  slugifyName,
  validateConnectionName,
  proposeConnectionName,
  proposeConnectionNameDetail,
  mergeSuggestions,
  renderHelperNotes,
  createSuggestionController,
  createDatabasePicker,
  createProjectPicker,
  createFileBrowser,
  isEnvForbidden,
  applyEnvDefaults,
  applyEnvDefaultsToMap,
  validateSchemaFields,
});

if (typeof window !== 'undefined') {
  window.GraiFormHelpers = GraiFormHelpers;
}
if (typeof globalThis !== 'undefined') {
  globalThis.GraiFormHelpers = GraiFormHelpers;
}
if (typeof module === 'object' && module && module.exports) {
  module.exports = GraiFormHelpers;
}
