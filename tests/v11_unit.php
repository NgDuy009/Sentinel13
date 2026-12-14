<?php
if (PHP_SAPI!=='cli') exit;
define('SENTINEL',true);
$cfg=require __DIR__.'/../private/config.php';
require __DIR__.'/../private/core.php';
require __DIR__.'/../private/simulation.php';
$tests=[];
function ok11(string $msg,bool $success):void {
    global $tests;
    $tests[]=$success;
    echo ($success?'PASS':'FAIL').' | '.$msg.PHP_EOL;
}
$cases=fixtures($cfg);
foreach ($cases as $key=>$record) $result[$key]=simulate($cfg,$record[2]);
$lock=$result['lock'];
ok11('lock only at threshold',$lock[3][5]==='warn' && $lock[4][5]==='stop');
ok11('blocked before / allowed at deadline',$lock[5][5]==='stop' && $lock[6][5]==='ok');
ok11('one IP never meets distinct-source condition',!distinct_warning(1));
ok11('different sources warning precedes lock',str_contains($result['sources'][2][4],'nhiều IP')&&$result['sources'][2][5]==='warn');
ok11('new client and recent failures',$result['recovered'][2][5]==='warn' && unusual_recovery(1,true) && !unusual_recovery(0,true));
ok11('rate returns after configured interval',$result['rate'][1][5]==='stop' && $result['rate'][2][5]==='ok');
ok11('sliding window excludes left boundary',$result['window'][2][3]===2);
ok11('reduced lock policy changes decisions',simulate(['lock_after'=>3]+$cfg,$cases['sources'][2])[2][5]==='stop');
ok11('15 characters with no composition rules',password_ok('trang sach mua thu') && !password_ok('bầu trời xanh'));
ok11('small blocklist and repetitive sequences',!password_ok('password123456789') && !password_ok(str_repeat('Ab',10)));
ok11('no control characters',!password_ok("Example\0TestForSecurity"));
$plain=bin2hex(random_bytes(16));$hash=secure_password($plain);
ok11('password hash roundtrip',verify_password($plain,$hash)&&!verify_password($plain.'a',$hash));
ok11('bcrypt legacy truncation not accepted',!verify_password(str_repeat('Q',73),password_hash(str_repeat('Q',72),PASSWORD_BCRYPT)));
ok11('admin activation bound to user and session',!admin_verified(['role'=>'admin','id'=>4,'session_version'=>1]));
ok11('evidence scope includes only owner',scope(['role'=>'user','id'=>5])===['user_id=?',[5]]);
ok11('user cannot inherit admin grant',!admin_verified(['role'=>'user']));
$fail=count($tests)-count(array_filter($tests));echo (count($tests)-$fail).'/'.count($tests).' passed'.PHP_EOL;exit($fail?1:0);
