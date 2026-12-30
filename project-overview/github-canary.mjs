import path from "node:path";
import {fileURLToPath} from "node:url";
import {probeGitHubCI} from "./adapters/github-readonly.mjs";

const numericId = value => /^[1-9]\d*$/.test(value ?? "") && Number.isSafeInteger(Number(value))
  ? Number(value) : null;

export function githubCanaryOptions(env) {
  const binding = {enabled: env.HUB_GITHUB_CANARY_ENABLED === "1",
    installationId: numericId(env.HUB_GITHUB_INSTALLATION_ID),
    repositoryId: numericId(env.HUB_GITHUB_REPOSITORY_ID),
    ownerId: numericId(env.HUB_GITHUB_OWNER_ID)};
  const credential = {
    installationId: numericId(env.HUB_GITHUB_TOKEN_INSTALLATION_ID),
    token: env.HUB_GITHUB_INSTALLATION_TOKEN,
    expiresAt: Date.parse(env.HUB_GITHUB_TOKEN_EXPIRES_AT),
  };
  return {binding, getInstallationToken: async () => credential};
}

export async function runGitHubCanary(args, {env = process.env, fetchImpl, now,
  stdout = process.stdout, stderr = process.stderr} = {}) {
  const pr = numericId(args[1]);
  const draftMode = args[0] === "--observe-draft";
  if (args.length !== 2 || (!draftMode && args[0] !== "--dry-ci") || pr === null) {
    stderr.write("Usage: node project-overview/github-canary.mjs --dry-ci|--observe-draft <positive PR number>\n");
    return 2;
  }
  let draftSelection;
  if (draftMode) {
    const number = numericId(env.HUB_DRAFT_OBSERVE_PR_NUMBER), pullId = numericId(env.HUB_DRAFT_OBSERVE_PULL_ID);
    const pullNode = env.HUB_DRAFT_OBSERVE_PULL_NODE, repositoryNode = env.HUB_DRAFT_OBSERVE_REPOSITORY_NODE;
    const isNode = v => typeof v === "string" && /^[A-Za-z0-9_=-]{1,128}$/.test(v);
    if (env.HUB_DRAFT_OBSERVE_ENABLED !== "1" || number !== pr || !pullId || !isNode(pullNode) || !isNode(repositoryNode)) {
      stderr.write("Draft観測は未設定、または対象のPR識別子が一致しません。\n");
      return 2;
    }
    draftSelection = {number, pullId, pullNode, repositoryNode};
  }
  const result = await probeGitHubCI({...githubCanaryOptions(env), pr, fetchImpl, now, draftSelection});
  stdout.write(JSON.stringify(result, null, 2) + "\n");
  if (result.reason === "binding-required") return 2;
  if (draftMode && result.pull?.draftStateAtRead === "unknown") return 1;
  return result.status === "observed" || result.status === "no-checks" ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await runGitHubCanary(process.argv.slice(2));
}
