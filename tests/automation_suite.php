<?php
// Only called inside the disposable database created in tests/check.php.
if (PHP_SAPI!=='cli' || !defined('SENTINEL') || empty($created)
    || !preg_match('/^sentinel_test_[a-f0-9]{12}$/D',$cfg['database'])
    || $db->query('SELECT DATABASE()')->fetchColumn()!==$cfg['database']) exit(2);

require_once __DIR__.'/../private/simulation.php';
$cfg['lock_after']=5;
$cfg['failure_window']=600;
$cfg['lock_seconds']=900;
$cfg['local_only']=true;
$cfg['mail_mode']='local_outbox';
$cfg['mail_outbox']=sys_get_temp_dir().DIRECTORY_SEPARATOR.'sentinel-mailtest-'.bin2hex(random_bytes(8));
$_SERVER['REMOTE_ADDR']='127.0.20.1';
$ps=bin2hex(random_bytes(18));
q($db,"INSERT INTO users(username,display_name,password_hash,created_at,email,email_verified_at) VALUES(?,?,?,?,?,?)",
   ['local_demo','Local demo',secure_password($ps),time(),'lab@example.test',time()]);
$who=(int)$db->lastInsertId();
$subject=row($db,$who);
$eventsFor=static function($type)use($db,$who) {
    return q($db,'SELECT * FROM events WHERE user_id=? AND event_type=? ORDER BY id',[$who,$type])->fetchAll();
};
try {
    check('V12 default warning before fifth failure',warning_threshold($cfg)===4);
    $model=simulate($cfg,fixtures($cfg)['lock'][2]);
    check('V12 lab warning and lock agree with policy',str_contains($model[3][4],'Cảnh báo sắp khóa')&&$model[4][5]==='stop');
    check('V12 new user has no signal',active_signals($db,$subject,time())===[]);
    check('V12 establishment of owner session',login($db,'local_demo',$ps)[0]);
    $ownerSession=$_SESSION;
    $at=time();
    $initial=pulse_tag($db,$subject,'account',$at);
    check('V12 unchanged pulse is stable',$initial===pulse_tag($db,$subject,'account',$at));
    check('V12 stamp tied to view',$initial!==pulse_tag($db,$subject,'logs',$at));
    check('V12 periodic full reconciliation',$initial!==pulse_tag($db,$subject,'account',$at+15));
    $expiry=session_deadline($db,$subject);
    current_user($db,false);
    check('V12 passive check does not advance deadline',$expiry===session_deadline($db,$subject));
    reset_auth();
    for ($i=0;$i<3;$i++) login($db,'local_demo','fixture');
    check('V12 no early alarm at three failures',!$eventsFor('PRELOCK')&&!$eventsFor('LOCK'));
    $out=login($db,'local_demo','fixture');
    $warn=$eventsFor('PRELOCK');
    check('V12 fourth failure warns without locking',count($warn)===1 && account_status(row($db,$who))==='active');
    [$meta,$proof]=alert_evidence($db,$warn[0]);
    check('V12 early warning linked to four failures',count($proof)===5&&$meta['rule_code']==='BEFORE_LOCK');
    check('V12 warning visible to owner',active_signals($db,$subject,time())[0][0]==='warn');
    check('V12 warning hidden from another account',!str_contains(signal_html($db,$user,time()),'local_demo'));
    check('V12 administrator sees warning',str_contains(signal_html($db,$admin,time()),'local_demo'));
    check('V12 old warning excluded at rolling boundary',active_signals($db,$subject,time()+600)===[]);
    $_SESSION=$ownerSession;
    $tag=pulse_tag($db,$subject,'account',$at);
    check('V12 new event changes stamp',$initial!==$tag);
    mark_notifications_read($db,$subject,(int)$warn[0]['id']);
    check('V12 reading a notification updates stamp',$tag!==pulse_tag($db,$subject,'account',$at));
    reset_auth();
    $out2=login($db,'local_demo','fixture');
    $locked=row($db,$who);
    check('V12 fifth failure triggers lock',count($eventsFor('LOCK'))===1&&account_status($locked)==='temporary');
    check('V12 lock state not disclosed on login',$out[1]===$out2[1]&&$out2[2]===401);
    check('V12 lock replaces early warning',active_signals($db,$subject,time())[0][0]==='lock');
    $until=(int)$locked['locked_until'];
    check('V12 deadline automatically clears active signal',!active_signals($db,$subject,$until));
    login($db,'local_demo',$ps);
    check('V12 no extension or duplicate lock',count($eventsFor('LOCK'))===1&&(int)row($db,$who)['locked_until']===$until);
    $letters=glob($cfg['mail_outbox'].'/*.json')?:[];
    check('V12 verified mailbox gets one warning and one lock',count($letters)===2);
    check('V12 mail omits password and tokens',!str_contains(implode('',array_map('file_get_contents',$letters)),$ps));
    check('V12 unverified email receives no message',!notify_security(['email'=>'unverified@example.test'],'LOCK',1,time(),$until));
    $_SESSION=$ownerSession;
    check('V12 legitimate active session preserved',current_user($db,false)!==null);
    reset_auth();
    q($db,'UPDATE users SET locked_until=? WHERE id=?',[time()-1,$who]);
    check('V12 successful login after expiry',login($db,'local_demo',$ps)[0]);
    reset_auth();
    $cfg['lock_after']=4;
    $_SERVER['REMOTE_ADDR']='127.0.20.2';
    for ($i=0;$i<3;$i++) login($db,'local_demo','fixture');
    check('V12 threshold four warns on third failure',count($eventsFor('PRELOCK'))===2&&account_status(row($db,$who))==='active');
    login($db,'local_demo','fixture');
    check('V12 threshold four locks on fourth failure',count($eventsFor('LOCK'))===2&&account_status(row($db,$who))==='temporary');
    q($db,'UPDATE users SET locked_until=0 WHERE id=?',[$who]);
    event($db,'UNLOCK',$subject,'','Fixture release');
    $raw=random_bytes(20);
    [$codes,$hashes]=recovery_codes();
    q($db,'INSERT INTO account_mfa(user_id,secret_box,last_step,recovery_hashes,enabled_at) VALUES(?,?,?,?,?)',
        [$who,seal_secret($raw,$who),-1,json_encode($hashes),time()]);
    $before=count($eventsFor('SUCCESS'));
    login($db,'local_demo',$ps);
    $parallel=$_SESSION;
    for($i=0;$i<3;$i++) complete_mfa($db,'invalid');
    reset_auth();login($db,'local_demo',$ps);
    complete_mfa($db,'invalid');
    check('V12 no factor cooldown at four errors',factor_pause_until($db,$who,time())===0);
    $r=complete_mfa($db,'invalid');
    $pause=factor_pause_until($db,$who,time());
    check('V12 fifth factor error across challenges pauses verification',$r[2]===429&&$pause>time()&&count($eventsFor('MFA_PAUSE'))===1);
    check('V12 no new session when step two paused',count($eventsFor('SUCCESS'))===$before);
    $_SESSION=$parallel;
    check('V12 prior challenge cannot complete while paused',complete_mfa($db,$codes[0])[2]===429);
    check('V12 fresh login cannot bypass temporary pause',login($db,'local_demo',$ps)[2]===401&&empty($_SESSION['pending_login']));
    check('V12 factor cooldown has an exact end',factor_pause_until($db,$who,$pause)===0);
    q($db,"UPDATE event_context SET expires_at=? WHERE event_id=?",[time()-1,$eventsFor('MFA_PAUSE')[0]['id']]);
    check('V12 valid recovery resumes after pause',login($db,'local_demo',$ps)[2]===202&&complete_mfa($db,$codes[0])[0]);
    reset_auth();
} finally {
    foreach(glob($cfg['mail_outbox'].'/*.json')?:[] as $file)unlink($file);
    if(is_dir($cfg['mail_outbox']))rmdir($cfg['mail_outbox']);
}
