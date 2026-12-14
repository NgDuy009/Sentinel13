<?php
if(PHP_SAPI!=='cli')exit;
define('SENTINEL',true);require __DIR__.'/../private/core.php';require __DIR__.'/../private/upgrade.php';require __DIR__.'/../private/live.php';
$n=0;$fail=0;function test10($name,$ok){global $n,$fail;$n++;if(!$ok)$fail++;echo ($ok?'PASS':'FAIL').' | '.$name.PHP_EOL;}
$a=['role'=>'admin','id'=>1];$u=['role'=>'user','id'=>2];
test10('admin may render only admin dashboard',live_view_allowed('admin',$a)&&!live_view_allowed('account',$a));
test10('user cannot render administrative data',!live_view_allowed('admin',$u)&&!live_view_allowed('users',$u)&&!live_view_allowed('audit',$u));
test10('personal dashboard and shared scoped views allowed',live_view_allowed('account',$u)&&live_view_allowed('alerts',$u)&&live_view_allowed('logs',$u));
test10('sensitive pages are not automatically replaced',!live_view_allowed('policy',$u)&&!live_view_allowed('profile',$u)&&!live_view_allowed('security',$a));
test10('unknown view cannot execute',!live_view_allowed('../private/config.php',$a));
[$w,$args]=account_filter("' OR 1=1",'temporary',1234);test10('search uses bound parameters',!str_contains($w,"' OR 1=1")&&$args[0]==="%' OR 1=1%"&&$args[3]===1234);
[$w,$args]=account_filter('','active',1234);test10('active filter includes expiry',str_contains($w,'locked_until<=?')&&$args[3]===1234);
[$w,$args]=account_filter('','disabled',1234);test10('disabled state has priority',str_contains($w,'enabled=0')&&count($args)===3);
test10('identical fragment has stable revision',live_revision('test')===live_revision('test')&&strlen(live_revision('test'))===64);
test10('changed fragment changes revision',live_revision('test')!==live_revision('test2'));
echo ($n-$fail).'/'.$n.' passed'.PHP_EOL;exit($fail?1:0);
