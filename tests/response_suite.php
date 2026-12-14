<?php
// Runs only from check.php, against a newly created, throwaway database.
if (PHP_SAPI!=='cli' || empty($created) || !preg_match('/^sentinel_test_[a-f0-9]{12}$/D',$cfg['database']??'')) exit(2);
$admin=row($db,(int)$admin['id']);
session_bind($admin,session_issue($db,$admin));
q($db,'INSERT INTO users(username,display_name,password_hash,created_at) VALUES(?,?,?,?)',
    ['response_demo','Tài khoản thử',secure_password(bin2hex(random_bytes(18))),time()]);
$uid13=(int)$db->lastInsertId(); $subject=row($db,$uid13);
session_issue($db,$subject);session_issue($db,$subject);
$version=account_tag($subject);
check('V13 ordinary user cannot use emergency control',!contain_account($db,$subject,$uid13,'Test only',$version));
check('V13 administrator must first reauthenticate',!contain_account($db,$admin,$uid13,'Test only',$version));
check('V13 two prior sessions',count(live_sessions($db,$subject))===2);
check('V13 administrative confirmation',verify_admin($db,$admin,$adminPass,''));
check('V13 empty reason rejected',!contain_account($db,$admin,$uid13,'   ',$version));
check('V13 protected administrator excluded',!contain_account($db,$admin,(int)$admin['id'],'Test only',account_tag($admin)));
$extended=time()+7200;
q($db,"UPDATE users SET locked_until=? WHERE id=?",[$extended,$uid13]);
$conflict=false;
try{contain_account($db,$admin,$uid13,'Test only',$version);}catch(DecisionChanged $ex){$conflict=true;}
check('V13 stale target rejected without session loss',$conflict&&count(live_sessions($db,$subject))===2);
$subject=row($db,$uid13);
check('V13 emergency decision accepted',contain_account($db,$admin,$uid13,'Test only',account_tag($subject)));
$after13=row($db,$uid13);
check('V13 emergency action does not shorten existing lock',(int)$after13['locked_until']===$extended);
check('V13 older sessions and pending challenges invalidated',count(live_sessions($db,$subject))===0&&(int)$after13['session_version']===(int)$subject['session_version']+1);
check('V13 own operator session kept',current_user($db,false)!==null);
$event13=one($db,"SELECT * FROM events WHERE user_id=? AND event_type='CONTAIN'",[$uid13]);
check('V13 lock decision has evidence',alert_evidence($db,$event13)[0]['rule_code']==='EMERGENCY_LOCK');
check('V13 reason in admin audit only',!str_contains($event13['detail'],'Test only')&&one($db,"SELECT reason FROM admin_audit_logs WHERE target_id=? AND action='CONTAIN'",[$uid13])['reason']==='Test only');
$case13=(int)$event13['id'];
$initial=review_tag($case13,null);
check('V13 review accepted with current version',update_alert($db,$admin,$case13,'investigating','Review A',$initial));
$conflict=false;
try{update_alert($db,$admin,$case13,'resolved','Review B',$initial);}catch(DecisionChanged $ex){$conflict=true;}
check('V13 old tab cannot close a changed review',$conflict&&notification_rows($db,$admin,'all',1,0,$case13)[0]['review_note']==='Review A');
$origin=event($db,'SUSPICIOUS',$after13,'','Test only');
event($db,'NEW_CLIENT',$after13,'','Test only');
check('V13 owner reports have highest priority',(int)notification_rows($db,$admin,'open',1)[0]['id']===$origin);
check('V13 admin report hidden from the user',!notification_rows($db,$after13,'all',1,0,$origin));
$_GET=['owner'=>(string)$uid13];
[$where,$args]=filters($admin,$db);
check('V13 exact owner filter',(int)one($db,'SELECT COUNT(DISTINCT user_id) AS n FROM events WHERE '.$where,$args)['n']===1);
$_GET=[];
load_policy($db);
$values=[];foreach(POLICY_FIELDS as $k=>$f)$values[$k]=(string)$cfg[$k];
$values['revision']=policy_tag($cfg);$values['lock_after']=$cfg['lock_after']===4?'5':'4';
check('V13 change policy with valid version',save_policy($db,$admin,$values));
$conflict=false;
try{save_policy($db,$admin,$values);}catch(DecisionChanged $ex){$conflict=true;}
check('V13 stale policy rolled back',$conflict&&!$db->inTransaction());
reset_auth();
