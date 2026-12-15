<?php
if(!defined('SENTINEL'))exit;
const ALERT_TYPES=['CONTAIN','PRELOCK','MFA_PAUSE','MULTI_SOURCE','ADMIN_DENIED','LOCK','RATE_LIMIT','NEW_CLIENT','NEW_IP','RECOVERED','MULTI_ACCOUNT','MFA_FAIL','RECOVERY_USED','MANUAL_LOCK','PERMANENT_LOCK','DISABLE','SUSPICIOUS'];
const POLICY_FIELDS=[ 'lock_after'=>['Số lần sai tối đa',3,10], 'failure_window'=>['Cửa sổ đếm lỗi (giây)',60,3600], 'lock_seconds'=>['Thời gian khóa (giây)',10,3600], 'rate_max'=>['Yêu cầu tối đa / IP',10,100], 'rate_window'=>['Cửa sổ giới hạn (giây)',30,300], 'session_idle'=>['Hết hạn phiên (giây)',300,7200] ];
function upgrade_schema(PDO $db):void {
 if(!$db->query("SHOW COLUMNS FROM users LIKE 'permanent_locked'")->fetch()){try{$db->exec("ALTER TABLE users ADD COLUMN permanent_locked TINYINT NOT NULL DEFAULT 0 AFTER locked_until");}catch(PDOException $ex){if(($ex->errorInfo[1]??0)!==1060)throw $ex;}}
 foreach(['event_reviews','security_settings','account_mfa','sessions','event_context','admin_audit_logs','password_reset_tokens','action_limits','alert_reads','support_requests'] as $table){try{$db->query('SELECT 1 FROM '.$table.' LIMIT 1');}catch(PDOException $ex){if($ex->getCode()!=='42S02')throw $ex;foreach(explode(';',file_get_contents(__DIR__.'/schema.sql')) as $sql)if(str_starts_with(trim($sql),'CREATE TABLE IF NOT EXISTS '.$table.' '))$db->exec($sql);}}
 foreach(['users'=>['email'=>'VARCHAR(190) NULL UNIQUE','email_verified_at'=>'BIGINT NULL','lock_reason'=>"VARCHAR(240) NOT NULL DEFAULT ''"],'rate_limits'=>['blocked_until'=>'BIGINT NOT NULL DEFAULT 0','blocked_event_id'=>'BIGINT UNSIGNED NULL'],'event_reviews'=>['status'=>"VARCHAR(24) NOT NULL DEFAULT 'resolved'",'note'=>"VARCHAR(240) NOT NULL DEFAULT ''"]] as $table=>$cols)foreach($cols as $col=>$def)if(!$db->query("SHOW COLUMNS FROM $table LIKE '$col'")->fetch()){try{$db->exec("ALTER TABLE $table ADD COLUMN $col $def");}catch(PDOException $ex){if(($ex->errorInfo[1]??0)!==1060)throw $ex;}}
 if(!$db->query("SHOW INDEX FROM events WHERE Key_name='ix_events_ip_time'")->fetch()){try{$db->exec('ALTER TABLE events ADD INDEX ix_events_ip_time(ip,created_at,event_type)');}catch(PDOException $ex){if(($ex->errorInfo[1]??0)!==1061)throw $ex;}}
 // Legacy acknowledgements remain closed. Existing explicit policy overrides remain unchanged.

}
function load_policy(PDO $db):void {global $cfg;foreach(q($db,"SELECT name,value FROM security_settings WHERE name IN ('lock_after','failure_window','lock_seconds','rate_max','rate_window','session_idle')") as $r){$f=POLICY_FIELDS[$r['name']]??null;if($f&&(int)$r['value'] >= $f[1]&&(int)$r['value'] <= $f[2])$cfg[$r['name']]=(int)$r['value'];}}
function alert_where(array $u):array {[$w,$a]=scope($u);$types=$u['role']==='admin'?ALERT_TYPES:array_merge(array_values(array_diff(ALERT_TYPES,['SUSPICIOUS'])),OWNER_INFO);return ['('.$w.') AND event_type IN ('.implode(',',array_fill(0,count($types),'?')).')',array_merge($a,$types)];}
function alert_open_clause():string{return "NOT EXISTS (SELECT 1 FROM event_reviews WHERE event_id=events.id AND audience=? AND status IN ('resolved','false_positive','recognized'))";}
function alert_rows(PDO $db,array $u,bool $unread=false,int $limit=10,int $offset=0):array {[$w,$a]=alert_where($u);$aud=$u['role']==='admin'?'admin':'user';return q($db,'SELECT events.*, (SELECT reviewed_at FROM event_reviews WHERE event_id=events.id AND audience=? AND status IN (\'resolved\',\'false_positive\',\'recognized\')) AS reviewed_at,(SELECT status FROM event_reviews WHERE event_id=events.id AND audience=?) AS review_status,(SELECT note FROM event_reviews WHERE event_id=events.id AND audience=?) AS review_note FROM events WHERE '.$w.($unread?' AND '.alert_open_clause():'').' ORDER BY id DESC LIMIT '.max(1,$limit).' OFFSET '.max(0,$offset),array_merge([$aud,$aud,$aud],$a,$unread?[$aud]:[]))->fetchAll();}
function unread_alerts(PDO $db,array $u):int {[$w,$a]=alert_where($u);return (int)one($db,'SELECT COUNT(*) AS n FROM events WHERE '.$w.' AND '.alert_open_clause(),array_merge($a,[$u['role']]))['n'];}
function review_alert(PDO $db,array $u,int $id):bool {return update_alert($db,$u,$id,$u['role']==='admin'?'resolved':'recognized',$u['role']==='admin'?'Đã rà soát':'');}
function save_policy(PDO $db,array $u,array $values):bool {if($u['role']!=='admin')return false;foreach(POLICY_FIELDS as $key=>$f){$v=$values[$key]??'';if(!is_string($v)||!ctype_digit($v)||(int)$v<$f[1]||(int)$v>$f[2])return false;}$db->beginTransaction();try{assert_admin_write($db,$u);$old=[];global $cfg;foreach(POLICY_FIELDS as $key=>$f){q($db,'INSERT IGNORE INTO security_settings(name,value) VALUES(?,?)',[$key,(int)$cfg[$key]]);$old[$key]=(int)one($db,'SELECT value FROM security_settings WHERE name=? FOR UPDATE',[$key])['value'];q($db,'UPDATE security_settings SET value=? WHERE name=?',[(int)$values[$key],$key]);}
if ((isset($values['revision'])||PHP_SAPI!=='cli')&&(!is_string($values['revision']??null)||!hash_equals(policy_tag($old),$values['revision']))) throw new DecisionChanged();
audit_admin($db,$u,'POLICY',null,'Cập nhật chính sách',$old,array_intersect_key($values,POLICY_FIELDS));event($db,'POLICY',$u,'','Cập nhật chính sách bảo vệ');$db->commit();return true;}catch(Throwable $ex){$db->rollBack();throw $ex;}}

// V9: Reading a notification is independent of closing an investigation.
// Admin inbox is shared by role; user inbox is scoped to the owner. Legacy reviews count as read.
function notification_unread_clause():string {
 return "NOT EXISTS (SELECT 1 FROM alert_reads ar WHERE ar.event_id=events.id AND ar.audience=?) AND NOT EXISTS (SELECT 1 FROM event_reviews er WHERE er.event_id=events.id AND er.audience=?)";
}
function notification_scope(array $u,string $filter):array {
 [$w,$a]=alert_where($u);$aud=$u['role'];
 if($filter==='updates'){
     $w.=$aud==='user'?' AND event_type IN '.notice_types_sql(OWNER_INBOX):' AND 1=0';
 }
 if($filter==='investigating'||$filter==='closed'){
     $status=$filter==='investigating'?"='investigating'":" IN ('resolved','false_positive')";
     $w.=$aud==='admin'?" AND EXISTS (SELECT 1 FROM event_reviews s WHERE s.event_id=events.id AND s.audience='admin' AND s.status".$status.")":' AND 1=0';
 }
 if($filter==='open' && $aud==='user') $w.=' AND event_type NOT IN '.notice_types_sql(OWNER_INFO);
 if($filter==='unread'||$filter==='history'){$c=notification_unread_clause();$w.=' AND '.($filter==='history'?'NOT ('.$c.')':'('.$c.')');$a=array_merge($a,[$aud,$aud]);}
 if($filter==='open'){$w.=' AND '.($aud==='admin'?alert_open_clause():"NOT EXISTS (SELECT 1 FROM event_reviews WHERE event_id=events.id AND audience=? AND status IN ('resolved','false_positive','recognized','suspect'))");$a[]=$aud;}
 return [$w,$a];
}
function notification_count(PDO $db,array $u,string $filter='unread'):int {
 [$w,$a]=notification_scope($u,$filter);return (int)one($db,'SELECT COUNT(*) AS n FROM events WHERE '.$w,$a)['n'];
}
function notification_rows(PDO $db,array $u,string $filter='all',int $limit=20,int $offset=0,?int $id=null):array {
 [$w,$a]=notification_scope($u,$filter);if($id!==null){$w.=' AND events.id=?';$a[]=$id;}$aud=$u['role'];
 return q($db,"SELECT events.*, er.status AS review_status, er.note AS review_note, er.reviewed_at, er.reviewed_by, COALESCE(ar.read_at,er.reviewed_at) AS read_at FROM events LEFT JOIN event_reviews er ON er.event_id=events.id AND er.audience=? LEFT JOIN alert_reads ar ON ar.event_id=events.id AND ar.audience=? WHERE ".$w.' ORDER BY '.($filter==='open'?priority_sql():'').'events.id DESC LIMIT '.max(1,min(100,$limit)).' OFFSET '.max(0,$offset),array_merge([$aud,$aud],$a))->fetchAll();
}
function mark_notifications_read(PDO $db,array $u,?int $id=null):bool {
 [$w,$a]=alert_where($u);$w.=' AND NOT EXISTS (SELECT 1 FROM event_reviews er WHERE er.event_id=events.id AND er.audience=?)';$a[]=$u['role'];if($id!==null){[$own,$ownArgs]=alert_where($u);if(!one($db,'SELECT id FROM events WHERE id=? AND '.$own,array_merge([$id],$ownArgs)))return false;$w.=' AND id=?';$a[]=$id;}
 // Only insert read receipts; never change an existing review, note, or security event.
 $insert=q($db,'INSERT IGNORE INTO alert_reads(event_id,audience,read_by,read_at) SELECT id,?,?,? FROM events WHERE '.$w,array_merge([$u['role'],$u['id'],time()],$a));if($insert->rowCount()){inbox_changed($db,$u);if($u['role']==='user')inbox_changed($db,['role'=>'admin']);}return true;
}
