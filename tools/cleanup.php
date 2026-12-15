<?php
// CLI only. Explicit opt-in cleanup; preserve accounts, MFA and admin audits.
if(PHP_SAPI!=='cli'){http_response_code(403);exit;}
define('SENTINEL',true);$cfg=require __DIR__.'/../private/config.php';require __DIR__.'/../private/core.php';require __DIR__.'/../private/upgrade.php';
if(($argv[1]??'')!=='--apply'){echo "Dry run only. Use --apply after backing up database.\n";exit;}
$db=db();upgrade_schema($db);$days=max(30,(int)($cfg['retention_days']??90));$now=time();$cut=$now-$days*86400;$db->beginTransaction();try{
 if(support_available($db))q($db,'DELETE FROM support_requests WHERE expires_at<=?',[$now]);
 $n=q($db,'DELETE FROM events WHERE created_at<?',[$cut])->rowCount();
 $s=q($db,'DELETE FROM sessions WHERE (revoked_at IS NOT NULL AND revoked_at<?) OR expires_at<?',[$cut,$cut])->rowCount();
 $t=q($db,'DELETE FROM password_reset_tokens WHERE expires_at<?',[$now-86400])->rowCount();
 q($db,'DELETE FROM action_limits WHERE window_start<?',[$now-86400]);q($db,'DELETE FROM rate_limits WHERE window_start<? AND blocked_until<?',[$now-86400,$now]);$db->commit();
 $dir=$cfg['mail_outbox']??__DIR__.'/../private/mail_outbox';foreach(glob($dir.'/*.json')?:[] as $file)if(filemtime($file)<$now-1800)unlink($file);
 echo "Removed $n events, $s sessions, $t expired token records. Admin audits retained.\n";
}catch(Throwable $ex){if($db->inTransaction())$db->rollBack();fwrite(STDERR,"Cleanup failed.\n");exit(1);}
