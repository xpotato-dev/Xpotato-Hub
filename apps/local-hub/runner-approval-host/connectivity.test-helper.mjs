// Test-only independent authority. Never embedded. Uses genuine generated signatures, not an assertion boolean.
import {createHash,randomBytes} from 'node:crypto';
import {verifyAuthenticationResponse} from '../passkey-verifier-source.mjs';
import {PROBE_ACTION,PROBE_ROLE,createOwnerConnectivitySource} from './connectivity-source.mjs';
export function connectivityFixture({ownerScope,readPinnedOwner,role,signal,id,publicKey,clock,checkFence=()=>true,onHold=()=>{},onRelease=()=>{}}){
 let count=0;const issued=new Map();
 const authority=Object.freeze({
  readVerifiedRole:role,
  beginScopedAssertion(s,b){
   for(const [k,x] of issued)if(x.s.expiresAt<=(clock??Date.now)())issued.delete(k);
   if(issued.size>=32 || issued.has(s.nonce))return null;
   const salt=randomBytes(32), digest=createHash('sha256').update(JSON.stringify(s,Object.keys(s).sort())).digest();
   const challenge=Buffer.concat([Buffer.from('hub-pilot-uv/v1\0'),salt,digest]).toString('base64url');
   issued.set(s.nonce,{s,b,challenge});return salt.toString('base64url');
  },
  async reserveVerifiedAssertion({subject,binding,response},stop){
   const intent=issued.get(subject.nonce);issued.delete(subject.nonce);
   if(stop.aborted||!intent||intent.s!==subject||intent.b!==binding)return null;
   const {challenge}=intent;
   const v=await verifyAuthenticationResponse({response,expectedChallenge:challenge,expectedOrigin:ownerScope.origin,expectedRPID:ownerScope.rpID,
     requireUserVerification:true,expectedType:'webauthn.get',credential:{id,publicKey,counter:count}});
   if(!v.verified||!v.authenticationInfo.userVerified||stop.aborted)return null;
   count=v.authenticationInfo.newCounter;return Object.freeze({subject,binding});
  },
  acquireCommitFence(token,s,b){
   if(token.subject!==s||token.binding!==b||!checkFence())return null;
   onHold();return Object.freeze({approvalId:'qa-'+s.nonce,authorizedSubject:s,grantId:b.grantId,authorityGeneration:b.authorityGeneration,
    expiresAt:s.expiresAt,current:checkFence,release:onRelease});
  },abandon(){}
 });
 return {source:createOwnerConnectivitySource({ownerScope,readPinnedOwner,authority,signal,clock}),count:()=>count,dropPrepared:()=>issued.clear()};
}
export const qaRole=({ownerId,origin,issuer,installation,epoch,runner,registrationGeneration,fingerprint,packageSha256,pinGeneration,credentialId,expiresAt})=>
 Object.freeze({state:'active',effects:Object.freeze(['record-connectivity-consent']),notBefore:0,purpose:PROBE_ACTION,role:PROBE_ROLE,grantId:'synthetic-approved-scope',authorityGeneration:'qa-role-revision-1',policySha256:'4'.repeat(64),ownerId,origin,issuer,installation,epoch,runner,registrationGeneration,fingerprint,packageSha256,pinGeneration,credentialId,expiresAt});
