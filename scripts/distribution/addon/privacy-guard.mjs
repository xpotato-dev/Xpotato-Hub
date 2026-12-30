// Conservative allow/disallow heuristic for distribution text metadata.
// It reports categories only: it must not echo source fragments or matches.
// A successful scan is not a substitute for signed provenance or a release review.
const homePath = /(?:\b[a-z]:[\\/]+(?:Users|Documents and Settings)[\\/]+[a-z0-9._ -]+|(?:^|[\s"'\x60=(])\/(?:home|Users)\/[a-z0-9._-]+(?:\/|\b))/iu;
const tailnet = /\b(?:[a-z0-9-]+\.)?tail[0-9a-f]{6,}\.ts\.net\b/iu;
const address = /[a-z0-9._%+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)/giu;
const exampleDomain = domain => /^(?:example\.(?:com|org|net))$/iu.test(domain) ||
  /\.(?:invalid|test|example|localhost)$/iu.test(domain);
const token = /(?:^|[^a-z0-9])(?:gh[pousr]_[a-z0-9]{30,}|github_pat_[a-z0-9_]{30,}|sk-(?:proj-)?[a-z0-9_-]{24,}|xox[baprs]-[a-z0-9-]{20,}|AKIA[A-Z0-9]{16})(?![a-z0-9_-])/iu;
const pem = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----\s+(?:[a-z0-9+/=]{20,}\s*)+-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/iu;

export function privateMetadataKinds(bytes) {
  const kinds=new Set();
  // UTF-8 is the normal source representation; BOM/UTF-16LE text is also
  // inspected so a common Windows encoding cannot hide a literal.
  const texts=[bytes.toString('utf8')];
  if (bytes.includes(0)) texts.push(bytes.toString('utf16le'));
  for (const original of texts) {
    // Literal escaped separators in JSON/JS should not evade the same check.
    const text=original.replace(/\\\\/gu,'\\');
    if(homePath.test(text))kinds.add('absolute-user-home-path');
    if(tailnet.test(text))kinds.add('private-tailnet-host');
    if([...text.matchAll(address)].some(m=>!exampleDomain(m[1])))kinds.add('non-example-email');
    if(token.test(text))kinds.add('credential-shaped-token');
    // Only a complete-looking block, not a source extraction regexp/header.
    if(pem.test(text.replace(/\\r?\\n/gu,'\n').replace(/\\n/gu,'\n')))kinds.add('private-key-shaped-material');
  }
  return [...kinds].sort();
}
