import { createHash } from "node:crypto";
import { CloudflareApiError, cfRequest, cfRequestAssetsForm } from "./cloudflare.js";

export interface WorkerFile {
  name: string;
  content_base64: string;
  content_type: string;
}
export interface AssetFile {
  path: string;
  content_base64: string;
  content_type: string;
}
const MAX_BYTES = 20 * 1024 * 1024;

export function validateModuleName(name: string): void {
  if (name.length > 512 || !/^[A-Za-z0-9_@.~+\/-]+$/.test(name) ||
      name.split("/").some(s => !s || s === "." || s === "..") || name === "metadata") {
    throw new CloudflareApiError("Invalid module name: use a relative filename without traversal or reserved metadata part.");
  }
}

function decode(content: string): Buffer {
  if (content.length > Math.ceil(MAX_BYTES / 3) * 4 ||
      content.length % 4 !== 0 || /[^A-Za-z0-9+/=]/.test(content)) {
    throw new CloudflareApiError("File content must be canonical base64, at most 20 MiB decoded.");
  }
  const bytes = Buffer.from(content, "base64");
  if (bytes.toString("base64") !== content) throw new CloudflareApiError("Non-canonical base64 file content.");
  return bytes;
}

export function prepareWorkerBundle(input: {
  mainModule: string;
  moduleType: "esm" | "service_worker";
  script?: string;
  modules?: WorkerFile[];
  assets?: AssetFile[];
}) {
  validateModuleName(input.mainModule);
  if (input.moduleType !== "esm" && (input.modules?.length || input.assets?.length)) {
    throw new CloudflareApiError("Multiple modules and static assets require module_type=esm.");
  }
  const parts = new Map<string, { bytes: Buffer; contentType: string }>();
  let size = 0;
  function addSize(n: number) {
    size += n;
    if (size > MAX_BYTES) throw new CloudflareApiError("Worker modules and assets exceed the combined 20 MiB limit.");
  }
  function checkType(type: string) {
    if (!/^[a-zA-Z0-9!#$&^_.+-]+\/[a-zA-Z0-9!#$&^_.+-]+$/.test(type)) {
      throw new CloudflareApiError("Invalid file content_type; use a MIME type without parameters.");
    }
  }
  if (input.script !== undefined) {
    const bytes = Buffer.from(input.script);
    addSize(bytes.length);
    parts.set(input.mainModule, { bytes, contentType: input.moduleType === "esm" ? "application/javascript+module" : "application/javascript" });
  }
  if ((input.modules?.length ?? 0) > 256 || (input.assets?.length ?? 0) > 1000) {
    throw new CloudflareApiError("At most 256 modules and 1000 assets are supported per deployment.");
  }
  for (const file of input.modules ?? []) {
    validateModuleName(file.name);
    if (parts.has(file.name)) throw new CloudflareApiError("Duplicate module filename (including the script entrypoint).");
    checkType(file.content_type);
    const bytes = decode(file.content_base64);
    addSize(bytes.length);
    parts.set(file.name, { bytes, contentType: file.content_type });
  }
  if (!parts.has(input.mainModule)) throw new CloudflareApiError("The main_module must be supplied by script or modules.");
  const manifest: Record<string, { hash: string; size: number }> = Object.create(null);
  const assetsByHash = new Map<string, { content: string; contentType: string }>();
  for (const file of input.assets ?? []) {
    if (!file.path.startsWith("/") || file.path.length > 1024 || /[\s\\%?#\x00-\x1f\x7f]/.test(file.path) ||
        file.path.slice(1).split("/").some(s => !s || s === "." || s === "..")) {
      throw new CloudflareApiError("Asset paths must be absolute URL paths without traversal, escapes, queries or fragments.");
    }
    if (manifest[file.path]) throw new CloudflareApiError("Duplicate asset path.");
    checkType(file.content_type);
    const bytes = decode(file.content_base64);
    addSize(bytes.length);
    // Include MIME type so equal bytes served with different types do not alias.
    const hash = createHash("sha256").update(file.content_type).update("\0").update(bytes).digest("hex").slice(0, 32);
    manifest[file.path] = { hash, size: bytes.length };
    assetsByHash.set(hash, { content: file.content_base64, contentType: file.content_type });
  }
  return { parts, manifest, assetsByHash, size };
}

/** JWTs stay in server memory; neither upload nor completion credentials are returned to clients. */
export async function uploadWorkerAssets(accountId: string, scriptName: string,
  bundle: ReturnType<typeof prepareWorkerBundle>,
  requests = { json: cfRequest, form: cfRequestAssetsForm }): Promise<string> {
  const { result: session } = await requests.json<{ jwt: string; buckets: string[][] }>(
    "POST", `/accounts/${accountId}/workers/scripts/${scriptName}/assets-upload-session`,
    { body: { manifest: bundle.manifest } },
  );
  if (!session?.jwt || !Array.isArray(session.buckets)) throw new CloudflareApiError("Invalid assets upload session response.");
  if (session.buckets.length === 0) return session.jwt;
  let completion: string | undefined;
  const requested = new Set<string>();
  for (const bucket of session.buckets) {
    if (!Array.isArray(bucket) || bucket.length === 0) throw new CloudflareApiError("Invalid empty asset upload bucket.");
    const form = new FormData();
    for (const hash of bucket) {
      const file = bundle.assetsByHash.get(hash);
      if (!file || requested.has(hash)) throw new CloudflareApiError("Asset upload session requested an unknown or duplicate file hash.");
      requested.add(hash);
      form.append(hash, new Blob([file.content], { type: file.contentType }), hash);
    }
    const { result } = await requests.form<{ jwt?: string }>(accountId, session.jwt, form);
    if (result?.jwt) completion = result.jwt;
  }
  if (!completion) throw new CloudflareApiError("Assets did not return a completion token; Worker was not deployed.");
  return completion;
}

export function buildBundleForm(metadata: Record<string, unknown>, bundle: ReturnType<typeof prepareWorkerBundle>): FormData {
  const form = new FormData();
  form.append("metadata", new Blob([JSON.stringify(metadata)], { type: "application/json" }));
  for (const [name, file] of bundle.parts) {
    form.append(name, new Blob([new Uint8Array(file.bytes)], { type: file.contentType }), name);
  }
  return form;
}
