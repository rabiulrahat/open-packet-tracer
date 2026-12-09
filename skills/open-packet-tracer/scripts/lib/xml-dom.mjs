// Lightweight zero-dependency XML DOM + CSS-subset query engine for Node.js
// Tailored for Cisco Packet Tracer (.pkt) XML parsing, seed cloning, and serialization.

const ENTITY_MAP = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: '\''
};

export function decodeXmlEntities(str) {
  return String(str).replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (full, ent) => {
    if (ent[0] === '#') {
      const cp = (ent[1] === 'x' || ent[1] === 'X')
        ? parseInt(ent.slice(2), 16)
        : parseInt(ent.slice(1), 10);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : full;
    }
    return ENTITY_MAP[ent] ?? full;
  });
}

export function escapeXmlText(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

export function escapeXmlAttr(str) {
  return escapeXmlText(str).replace(/"/g, '&quot;');
}

export class XmlText {
  constructor(text = '', ownerDocument = null) {
    this.nodeType = 3;
    this.data = String(text);
    this.parentNode = null;
    this.ownerDocument = ownerDocument;
  }

  get textContent() {
    return this.data;
  }

  set textContent(val) {
    this.data = val == null ? '' : String(val);
  }

  cloneNode() {
    return new XmlText(this.data, this.ownerDocument);
  }
}

function matchesSelectorPart(el, part) {
  if (!part || el.nodeType !== 1) return false;
  if (part === '*') return true;
  return el.tagName === part;
}

function splitSelectorChain(sel) {
  // Parse tag chains supporting '>' direct child and ' ' descendant combinators
  const tokens = [];
  const clean = String(sel || '').trim();
  if (!clean) return tokens;
  const spaced = clean.replace(/\s*>\s*/g, ' > ').trim();
  for (const part of spaced.split(/\s+/)) {
    if (part) tokens.push(part);
  }
  return tokens;
}

function matchesChainFrom(el, chain, rootBoundary) {
  // Check right-to-left along chain
  let idx = chain.length - 1;
  if (!matchesSelectorPart(el, chain[idx])) return false;
  idx--;
  let cur = el;
  while (idx >= 0) {
    const tok = chain[idx];
    if (tok === '>') {
      idx--;
      if (idx < 0) return false;
      const parent = cur.parentNode;
      if (!parent || parent.nodeType !== 1) return false;
      if (!matchesSelectorPart(parent, chain[idx])) return false;
      cur = parent;
      idx--;
    } else {
      let anc = cur.parentNode;
      let matched = false;
      while (anc && anc.nodeType === 1) {
        if (matchesSelectorPart(anc, tok)) {
          cur = anc;
          matched = true;
          break;
        }
        if (anc === rootBoundary) break;
        anc = anc.parentNode;
      }
      if (!matched) return false;
      idx--;
    }
  }
  return true;
}

export class XmlElement {
  constructor(tagName, ownerDocument = null) {
    this.nodeType = 1;
    this.tagName = String(tagName);
    this.attrs = new Map();
    this.childNodes = [];
    this.parentNode = null;
    this.ownerDocument = ownerDocument;
  }

  get children() {
    const out = [];
    for (let i = 0; i < this.childNodes.length; i++) {
      if (this.childNodes[i].nodeType === 1) out.push(this.childNodes[i]);
    }
    return out;
  }

  get firstChild() {
    return this.childNodes[0] || null;
  }

  get firstElementChild() {
    for (let i = 0; i < this.childNodes.length; i++) {
      if (this.childNodes[i].nodeType === 1) return this.childNodes[i];
    }
    return null;
  }

  get nextElementSibling() {
    if (!this.parentNode || !Array.isArray(this.parentNode.childNodes)) return null;
    const siblings = this.parentNode.childNodes;
    const idx = siblings.indexOf(this);
    if (idx < 0) return null;
    for (let i = idx + 1; i < siblings.length; i++) {
      if (siblings[i].nodeType === 1) return siblings[i];
    }
    return null;
  }

  get textContent() {
    if (this.childNodes.length === 0) return '';
    if (this.childNodes.length === 1 && this.childNodes[0].nodeType === 3) {
      return this.childNodes[0].data;
    }
    let out = '';
    for (let i = 0; i < this.childNodes.length; i++) {
      out += this.childNodes[i].textContent;
    }
    return out;
  }

  set textContent(val) {
    for (let i = 0; i < this.childNodes.length; i++) {
      this.childNodes[i].parentNode = null;
    }
    this.childNodes = [];
    const s = val == null ? '' : String(val);
    if (s.length > 0) {
      const txt = new XmlText(s, this.ownerDocument);
      txt.parentNode = this;
      this.childNodes.push(txt);
    }
  }

  getAttribute(name) {
    const key = String(name);
    return this.attrs.has(key) ? this.attrs.get(key) : null;
  }

  setAttribute(name, value) {
    this.attrs.set(String(name), String(value));
  }

  removeAttribute(name) {
    this.attrs.delete(String(name));
  }

  appendChild(node) {
    if (!node) return node;
    if (node.parentNode && typeof node.parentNode.removeChild === 'function') {
      node.parentNode.removeChild(node);
    }
    node.parentNode = this;
    this.childNodes.push(node);
    return node;
  }

  removeChild(node) {
    const idx = this.childNodes.indexOf(node);
    if (idx >= 0) {
      this.childNodes.splice(idx, 1);
      node.parentNode = null;
    }
    return node;
  }

  cloneNode(deep = false) {
    const copy = new XmlElement(this.tagName, this.ownerDocument);
    for (const [k, v] of this.attrs.entries()) copy.attrs.set(k, v);
    if (deep) {
      for (const child of this.childNodes) {
        const cloned = child.cloneNode(true);
        cloned.parentNode = copy;
        copy.childNodes.push(cloned);
      }
    }
    return copy;
  }

  getElementsByTagName(tagName) {
    const want = String(tagName);
    const results = [];
    const stack = [...this.childNodes].reverse();
    while (stack.length > 0) {
      const node = stack.pop();
      if (node.nodeType !== 1) continue;
      if (want === '*' || node.tagName === want) results.push(node);
      for (let i = node.childNodes.length - 1; i >= 0; i--) {
        if (node.childNodes[i].nodeType === 1) stack.push(node.childNodes[i]);
      }
    }
    return results;
  }

  querySelectorAll(selector) {
    const selectors = String(selector || '').split(',').map(s => splitSelectorChain(s)).filter(c => c.length > 0);
    if (!selectors.length) return [];
    const results = [];
    const stack = [...this.childNodes].reverse();
    while (stack.length > 0) {
      const node = stack.pop();
      if (node.nodeType !== 1) continue;
      if (selectors.some(chain => matchesChainFrom(node, chain, this))) {
        results.push(node);
      }
      for (let i = node.childNodes.length - 1; i >= 0; i--) {
        if (node.childNodes[i].nodeType === 1) stack.push(node.childNodes[i]);
      }
    }
    return results;
  }

  querySelector(selector) {
    const selectors = String(selector || '').split(',').map(s => splitSelectorChain(s)).filter(c => c.length > 0);
    if (!selectors.length) return null;
    const stack = [...this.childNodes].reverse();
    while (stack.length > 0) {
      const node = stack.pop();
      if (node.nodeType !== 1) continue;
      if (selectors.some(chain => matchesChainFrom(node, chain, this))) {
        return node;
      }
      for (let i = node.childNodes.length - 1; i >= 0; i--) {
        if (node.childNodes[i].nodeType === 1) stack.push(node.childNodes[i]);
      }
    }
    return null;
  }
}

export class XmlDocument {
  constructor() {
    this.nodeType = 9;
    this.documentElement = null;
  }

  createElement(tagName) {
    return new XmlElement(tagName, this);
  }

  importNode(node, deep = false) {
    if (!node || typeof node.cloneNode !== 'function') {
      throw new Error('importNode: invalid XML node');
    }
    const cloned = node.cloneNode(Boolean(deep));
    const rebindOwner = (n) => {
      n.ownerDocument = this;
      if (n.childNodes) {
        for (const c of n.childNodes) rebindOwner(c);
      }
    };
    rebindOwner(cloned);
    cloned.parentNode = null;
    return cloned;
  }

  getElementsByTagName(tagName) {
    if (!this.documentElement) return [];
    const want = String(tagName);
    const out = [];
    if (want === '*' || this.documentElement.tagName === want) out.push(this.documentElement);
    out.push(...this.documentElement.getElementsByTagName(want));
    return out;
  }

  querySelectorAll(selector) {
    if (!this.documentElement) return [];
    const selectors = String(selector || '').split(',').map(s => splitSelectorChain(s)).filter(c => c.length > 0);
    if (!selectors.length) return [];
    const results = [];
    const stack = [this.documentElement];
    while (stack.length > 0) {
      const node = stack.pop();
      if (node.nodeType !== 1) continue;
      if (selectors.some(chain => matchesChainFrom(node, chain, null))) {
        results.push(node);
      }
      for (let i = node.childNodes.length - 1; i >= 0; i--) {
        if (node.childNodes[i].nodeType === 1) stack.push(node.childNodes[i]);
      }
    }
    return results;
  }

  querySelector(selector) {
    if (!this.documentElement) return null;
    const selectors = String(selector || '').split(',').map(s => splitSelectorChain(s)).filter(c => c.length > 0);
    if (!selectors.length) return null;
    const stack = [this.documentElement];
    while (stack.length > 0) {
      const node = stack.pop();
      if (node.nodeType !== 1) continue;
      if (selectors.some(chain => matchesChainFrom(node, chain, null))) {
        return node;
      }
      for (let i = node.childNodes.length - 1; i >= 0; i--) {
        if (node.childNodes[i].nodeType === 1) stack.push(node.childNodes[i]);
      }
    }
    return null;
  }
}

export class DOMParser {
  parseFromString(xmlText, mimeType = 'application/xml') {
    if (mimeType && !/xml|html/i.test(String(mimeType))) {
      throw new Error(`Unsupported MIME type: ${mimeType}`);
    }
    const src = String(xmlText || '');
    const doc = new XmlDocument();
    const stack = [];
    let pos = 0;
    const len = src.length;

    const pushText = (rawText) => {
      if (!rawText) return;
      const top = stack[stack.length - 1];
      if (!top) return;
      const txt = new XmlText(decodeXmlEntities(rawText), doc);
      txt.parentNode = top;
      top.childNodes.push(txt);
    };

    while (pos < len) {
      const lt = src.indexOf('<', pos);
      if (lt === -1) {
        if (pos < len && stack.length > 0) pushText(src.slice(pos));
        break;
      }
      if (lt > pos && stack.length > 0) {
        pushText(src.slice(pos, lt));
      }

      if (src.startsWith('<!--', lt)) {
        const end = src.indexOf('-->', lt + 4);
        if (end === -1) throw new Error('Malformed XML: unterminated comment');
        pos = end + 3;
        continue;
      }
      if (src.startsWith('<![CDATA[', lt)) {
        const end = src.indexOf(']]>', lt + 9);
        if (end === -1) throw new Error('Malformed XML: unterminated CDATA');
        const top = stack[stack.length - 1];
        if (top) {
          const txt = new XmlText(src.slice(lt + 9, end), doc);
          txt.parentNode = top;
          top.childNodes.push(txt);
        }
        pos = end + 3;
        continue;
      }
      if (src.startsWith('<?', lt)) {
        const end = src.indexOf('?>', lt + 2);
        if (end === -1) throw new Error('Malformed XML: unterminated processing instruction');
        pos = end + 2;
        continue;
      }
      if (src.startsWith('<!DOCTYPE', lt) || src.startsWith('<!doctype', lt)) {
        const end = src.indexOf('>', lt + 9);
        if (end === -1) throw new Error('Malformed XML: unterminated DOCTYPE');
        pos = end + 1;
        continue;
      }

      if (src[lt + 1] === '/') {
        const gt = src.indexOf('>', lt + 2);
        if (gt === -1) throw new Error('Malformed XML: unterminated closing tag');
        const closeTag = src.slice(lt + 2, gt).trim();
        const openEl = stack.pop();
        if (!openEl || openEl.tagName !== closeTag) {
          throw new Error(`Malformed XML: unexpected closing tag </${closeTag}> (expected </${openEl ? openEl.tagName : 'none'}>)`);
        }
        pos = gt + 1;
        continue;
      }

      // Opening or self-closing tag
      let p = lt + 1;
      while (p < len && !/[\s/>]/.test(src[p])) p++;
      const tagName = src.slice(lt + 1, p);
      if (!tagName) throw new Error(`Malformed XML: empty tag near index ${lt}`);

      const el = new XmlElement(tagName, doc);
      let selfClosing = false;

      while (p < len) {
        while (p < len && /\s/.test(src[p])) p++;
        if (p >= len) throw new Error(`Malformed XML: unterminated <${tagName}>`);
        if (src[p] === '/' && src[p + 1] === '>') {
          selfClosing = true;
          p += 2;
          break;
        }
        if (src[p] === '>') {
          p++;
          break;
        }
        const aStart = p;
        while (p < len && !/[\s=/>]/.test(src[p])) p++;
        const attrName = src.slice(aStart, p);
        while (p < len && /\s/.test(src[p])) p++;
        if (src[p] === '=') {
          p++;
          while (p < len && /\s/.test(src[p])) p++;
          const q = src[p];
          if (q === '"' || q === '\'') {
            p++;
            const vEnd = src.indexOf(q, p);
            if (vEnd === -1) throw new Error(`Malformed XML: unterminated attribute "${attrName}"`);
            el.attrs.set(attrName, decodeXmlEntities(src.slice(p, vEnd)));
            p = vEnd + 1;
          } else {
            const vStart = p;
            while (p < len && !/[\s/>]/.test(src[p])) p++;
            el.attrs.set(attrName, decodeXmlEntities(src.slice(vStart, p)));
          }
        } else if (attrName) {
          el.attrs.set(attrName, '');
        }
      }

      const parent = stack[stack.length - 1];
      if (parent) {
        el.parentNode = parent;
        parent.childNodes.push(el);
      } else if (!doc.documentElement) {
        doc.documentElement = el;
      }

      if (!selfClosing) {
        stack.push(el);
      }
      pos = p;
    }

    if (stack.length > 0) {
      throw new Error(`Malformed XML: unclosed tag <${stack[stack.length - 1].tagName}>`);
    }
    if (!doc.documentElement) {
      throw new Error('Malformed XML: missing root document element');
    }
    return doc;
  }
}

export class XMLSerializer {
  serializeToString(root) {
    const target = root && root.nodeType === 9 ? root.documentElement : root;
    if (!target) return '';
    const out = [];
    const serializeNode = (node) => {
      if (node.nodeType === 3) {
        out.push(escapeXmlText(node.data));
        return;
      }
      if (node.nodeType !== 1) return;
      out.push('<', node.tagName);
      for (const [k, v] of node.attrs.entries()) {
        out.push(' ', k, '="', escapeXmlAttr(v), '"');
      }
      if (node.childNodes.length === 0) {
        out.push('/>');
        return;
      }
      out.push('>');
      for (let i = 0; i < node.childNodes.length; i++) {
        serializeNode(node.childNodes[i]);
      }
      out.push('</', node.tagName, '>');
    };
    serializeNode(target);
    return out.join('');
  }
}
