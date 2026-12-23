import { inspectHeldGit } from './held-git-route.mjs';
import { gitInput,encodeGitResult } from './git-contract.mjs';
try{
 const [root,rootId,gitId,exe,repoId,expectedSha,...extra]=process.argv.slice(2);
 if(extra.length)throw Error('Invalid Git recipe');
 gitInput(repoId,expectedSha);
 const result=await inspectHeldGit(root,rootId,gitId,exe,repoId,expectedSha);
 console.log(encodeGitResult(result,expectedSha));
}catch{process.exitCode=1;}
