<?php
// Runs in tests/check.php only, with an isolated database and synthetic profiles.
if (PHP_SAPI!=='cli'||empty($created)||!preg_match('/^sentinel_test_[0-9a-f]{12}$/D',$cfg['database']??'')) exit(2);
(function(PDO $db){
    $now=time();
    q($db,'INSERT INTO users(username,display_name,password_hash,created_at) VALUES(?,?,?,?)',
        ['sample_support','Người dùng mẫu',secure_password(bin2hex(random_bytes(18))),$now]);
    $uid=(int)$db->lastInsertId();$owner=row($db,$uid);
    $ticket=['supplied_name'=>'Người dùng mẫu','email_hint'=>'','email_match'=>0,'profile_hash'=>support_profile($owner)];
    check('Support queue installed with schema',support_available($db));
    check('Matching name permits identity review',support_matches($ticket,$owner));
    check('Mismatched name ineligible',!support_matches(array_replace($ticket,['supplied_name'=>'Tên khác']),$owner));
    check('Disabled profile ineligible',!support_matches($ticket,array_replace($owner,['enabled'=>0])));
    check('Permanent lock cannot be released via support',!support_matches($ticket,array_replace($owner,['permanent_locked'=>1])));
    check('Administrator cannot be reset via support',!support_matches($ticket,array_replace($owner,['role'=>'admin'])));
    check('Stale profile ineligible',!support_matches($ticket,array_replace($owner,['session_version'=>8])));
    $mailOwner=array_replace($owner,['email'=>'owner@example.test','email_verified_at'=>$now]);
    $mailTicket=array_replace($ticket,['profile_hash'=>support_profile($mailOwner)]);
    check('Verified email cannot be omitted',!support_matches($mailTicket,$mailOwner));
    $mailTicket['email_match']=1;
    check('Server-side address match accepted',support_matches($mailTicket,$mailOwner));
    check('Admin step-up required',in_array('support_decide',PRIVILEGED,true));
    $lock=event($db,'LOCK',$owner,'','test');
    $g=['name'=>'sample_support','end'=>$now+900,'lock'=>$lock,'nonce'=>bin2hex(random_bytes(16))];
    $_SESSION['gate']=$g;
    check('Login follows the originating lock only',gate_status($db)['state']==='wait');
    event($db,'UNLOCK',$owner,'','test');
    check('Manual unlock replaces timer',gate_status($db)['state']==='unlocked');
    unset($_SESSION['gate']);
    check('No receipt, no public status',gate_status($db)===[]);
    $ref=strtoupper(bin2hex(random_bytes(6)));
    q($db,"INSERT INTO support_requests(ref,user_id,kind,supplied_name,profile_hash,created_at,expires_at)
        VALUES(?,?,'reset',?,?,?,?)",[$ref,$uid,$owner['display_name'],$ticket['profile_hash'],$now,$now+900]);
    $_SESSION['gate']=$g+['ref'=>$ref];
    check('Unlock and password request are separate',gate_status($db)['state']==='open_pending');
    check('Only open requests count',support_count($db)===1);
    $marker=support_marker($db,$uid);
    q($db,"UPDATE support_requests SET status='code',lock_marker=? WHERE ref=?",[$marker,$ref]);
    check('Recent decision visible to submitter',gate_status($db)['state']==='code'&&support_count($db)===0);
    event($db,'MANUAL_LOCK',$owner,'','test');
    check('New lock invalidates earlier approval',gate_status($db)['state']==='expired');
    reset_auth();
    check('Login state cleared on session rotation',gate_status($db)===[]);
})($db);
