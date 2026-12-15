<?php
declare(strict_types=1);
if (!defined('SENTINEL')) exit;

function has_argon(): bool {
    return in_array('argon2id', password_algos(), true);
}

function password_hint(): string {
    return (has_argon() ? '15–128 ký tự' : 'Từ 15 ký tự, tối đa 72 byte (bcrypt)')
        . '. Dùng cụm từ riêng, tránh chuỗi lặp hoặc dễ đoán.';
}

function password_ok(string $p): bool {
    if (strlen($p) > (has_argon() ? 512 : 72) || !preg_match('/^[^\p{Cc}]{15,128}$/uD', $p)) return false;
    $v = strtolower(trim($p));
    if ($v === '' || preg_match('/^(.{1,6})\1+$/uD', $v)) return false;
    if (preg_match('/^(password|matkhau|qwerty|sentinel|admin|student|letmein)[!@#$._0-9 -]*$/D', $v)) return false;
    return !in_array($v, ['123456789012345','1234567890123456','12345678901234567890','qwertyuiopasdfgh','passwordpassword','correct horse battery staple'], true);
}

function secure_password(string $plain): string {
    if (!password_ok($plain)) throw new InvalidArgumentException('Password policy');
    return has_argon()
        ? password_hash($plain, PASSWORD_ARGON2ID, ['memory_cost'=>19456,'time_cost'=>2,'threads'=>1])
        : password_hash($plain, PASSWORD_BCRYPT, ['cost'=>12]);
}

function verify_password(string $plain, string $hash): bool {
    $limit = str_starts_with($hash, '$2') ? 72 : 512;
    return strlen($plain)<=$limit && !str_contains($plain,"\0") && password_verify($plain,$hash);
}

function dummy_hash(): string {
    return has_argon()
        ? '$argon2id$v=19$m=19456,t=2,p=1$dFRwb1Y1U09qV09QSS9wZg$L7Adb5gKxiegDB8VQsHebu60BL71GdevTbKJgSv+ELo'
        : '$2y$12$dL2NTPG66R0CK2H/ucdXrucG49D/oBOTVA9ETBDCrR/Jrm/xAgrP.';
}

function setup_account(string $username, string $password, string $repeat): void {
    global $cfg;
    if (!username_ok($username) || !password_ok($password) || $password!==$repeat) {
        throw new InvalidArgumentException('Kiểm tra tên, mật khẩu và phần xác nhận. '.password_hint());
    }
    $base=dirname($cfg['mfa_key_path']);
    if (!is_dir($base) && !@mkdir($base,0700,true) && !is_dir($base)) throw new RuntimeException('Vault unavailable');
    if (!is_writable($base)) throw new RuntimeException('Vault not writable');
    if (!preg_match('/^[a-zA-Z0-9_]{1,64}$/D',$cfg['database'])) throw new RuntimeException('Invalid database name');
    try { $db=db(); }
    catch (PDOException $ex) {
        if ((int)($ex->errorInfo[1]??0)!==1049) throw $ex;
        db(false)->exec('CREATE DATABASE IF NOT EXISTS `'.$cfg['database'].'` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci');
        $db=db();
    }
    $lock='sentinel:setup:'.substr(hash('sha256',$cfg['database']),0,32);
    if ((int)one($db,'SELECT GET_LOCK(?,5) AS ok',[$lock])['ok']!==1) throw new RuntimeException('Busy');
    try {
        foreach(explode(';',file_get_contents(__DIR__.'/schema.sql')) as $sql) {
            if (trim($sql)!=='') $db->exec($sql);
        }
        if (one($db,'SELECT id FROM users LIMIT 1')) throw new RuntimeException('Setup already complete');
        $db->beginTransaction();
        q($db,"INSERT INTO users(username,display_name,password_hash,role,created_at) VALUES(?,?,?,'admin',?)",
            [$username,'Quản trị Sentinel',secure_password($password),time()]);
        $db->commit();
    } catch (Throwable $ex) {
        if ($db->inTransaction()) $db->rollBack();
        throw $ex;
    } finally {
        q($db,'SELECT RELEASE_LOCK(?)',[$lock]);
    }
}

function lock_deadline(int $count,int $now,array $policy): int {
    return $count >= $policy['lock_after'] ? $now+$policy['lock_seconds'] : 0;
}
function unusual_recovery(int $recent,bool $new): bool {
    return $recent>=3 || ($recent>0 && $new);
}
function source_allowed(int $hits,int $until,int $now,array $policy): bool {
    return $until <= $now && $hits < $policy['rate_max'];
}
function distinct_warning(int $sources): bool {
    return $sources>=3;
}

// Called after FAIL, inside the transaction holding the user row lock.
function detect_sources(PDO $db,array $u,int $now,int $start): void {
    $boundary=(int)one($db,"SELECT COALESCE(MAX(id),0) AS last_id FROM events WHERE user_id=? AND event_type IN ('SUCCESS','LOCK','UNLOCK','MANUAL_LOCK','PASSWORD','RESET_SELF','RESET_PASSWORD')",[$u['id']])['last_id'];
    $rows=q($db,"SELECT id,ip,event_type FROM events WHERE user_id=? AND id>? AND created_at BETWEEN ? AND ? AND event_type IN ('FAIL','MULTI_SOURCE') ORDER BY id",
        [$u['id'],$boundary,$start,$now])->fetchAll();
    if (in_array('MULTI_SOURCE',array_column($rows,'event_type'),true)) return;
    $n=count(array_unique(array_column($rows,'ip')));
    if (!distinct_warning($n)) return;
    $id=event($db,'MULTI_SOURCE',$u,'',"$n IP khác nhau cùng có lần đăng nhập sai vào tài khoản trong cửa sổ theo dõi.",$now);
    context_event($db,$id,'MULTI_SOURCE',$start,$now,'Cảnh báo sớm. Chỉ khóa nếu đạt ngưỡng số lần sai.',null,array_column($rows,'id'));
}

const PRIVILEGED = ['support_decide','contain','create_user','edit_user','reset_password','unlock','disable','enable','manual_lock',
    'permanent_lock','admin_revoke','policy_save','download_csv','download_excel'];

function admin_verified(array $u): bool {
    $g=$_SESSION['elevated']??[];
    return $u['role']==='admin' && ($g['until']??0)>time() && ($g['sid']??0)>0
        && $g['sid']===($_SESSION['sid']??null) && $g['uid']===(int)$u['id']
        && $g['version']===(int)$u['session_version'];
}

function verify_admin(PDO $db,array $u,string $pass,string $factor): bool {
    unset($_SESSION['elevated']);
    if ($u['role']!=='admin' || !action_limit($db,'verify_admin:'.$u['id'],5,300)
        || !action_limit($db,'verify_admin_ip:'.client_ip(),15,300)) return false;
    $db->beginTransaction();
    try {
        $a=one($db,"SELECT * FROM users WHERE id=? AND role='admin' FOR UPDATE",[$u['id']]);
        if (!$a || account_status($a)!=='active' || !session_is_live($db,$a)) {
            $db->rollBack(); return false;
        }
        $m=mfa_record($db,(int)$a['id'],true);
        if (!reauth_password($a,$pass) || ($m && !mfa_consume($db,$a,$m,$factor))) {
            event($db,'ADMIN_DENIED',$a,'','Không thể xác nhận thao tác quản trị.');
            $db->commit(); return false;
        }
        audit_admin($db,$a,'REAUTH',null,'Xác minh quyền thao tác trong 5 phút');
        $db->commit();
        if (!session_regenerate_id(true)) return false;
        $_SESSION['csrf']=bin2hex(random_bytes(32));
        $_SESSION['elevated']=['sid'=>$_SESSION['sid'],'uid'=>(int)$a['id'],'version'=>(int)$a['session_version'],'until'=>time()+300];
        return true;
    } catch (Throwable $ex) {
        if ($db->inTransaction()) $db->rollBack();
        throw $ex;
    }
}

function assert_admin_write(PDO $db,array $u): void {
    $a=one($db,"SELECT * FROM users WHERE id=? AND role='admin' FOR UPDATE",[$u['id']]);
    if (!$a || !admin_verified($a) || account_status($a)!=='active' || !session_is_live($db,$a)) {
        throw new RuntimeException('Privilege expired');
    }
}
