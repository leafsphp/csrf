<?php

declare(strict_types=1);

use Leaf\Anchor\CSRF;

// A visitor with no session cookie, on a request CSRF will not check,
// should get no session until something asks for the token.

beforeEach(function () {
    resetCsrfState();

    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }

    $_SESSION = [];
    $_SERVER['REQUEST_URI'] = '/';

    unset($_COOKIE[session_name()]);

    CSRF::config(['lazy' => true, 'except' => []]);
});

afterEach(function () {
    unset($_COOKIE[session_name()]);

    CSRF::config(['lazy' => true, 'except' => []]);
});

test('a GET from a visitor with no session starts no session', function () {
    $_SERVER['REQUEST_METHOD'] = 'GET';

    CSRF::init();

    expect(session_status())->not()->toBe(PHP_SESSION_ACTIVE);
    expect($_SESSION)->not()->toHaveKey(csrfSecretKey());
});

test('asking for the token starts the session and creates the token', function () {
    $_SERVER['REQUEST_METHOD'] = 'GET';

    CSRF::init();
    $token = CSRF::token();

    expect(session_status())->toBe(PHP_SESSION_ACTIVE);
    expect($token)->toBeString()->not()->toBe('');
    expect($_SESSION[csrfSecretKey()])->toBe($token);
    expect(CSRF::token())->toBe($token);
});

test('form() starts the session and prints the token', function () {
    $_SERVER['REQUEST_METHOD'] = 'GET';

    CSRF::init();

    ob_start();
    CSRF::form();
    $output = ob_get_clean();

    expect(session_status())->toBe(PHP_SESSION_ACTIVE);
    expect($output)->toContain('value="' . $_SESSION[csrfSecretKey()] . '"');
});

test('a visitor who sends a session cookie gets their session straight away', function () {
    $_SERVER['REQUEST_METHOD'] = 'GET';
    $_COOKIE[session_name()] = 'returningvisitor';

    CSRF::init();

    expect(session_status())->toBe(PHP_SESSION_ACTIVE);
    expect($_SESSION)->toHaveKey(csrfSecretKey());
});

test('a request that will be checked starts the session straight away', function () {
    $_SERVER['REQUEST_METHOD'] = 'POST';

    CSRF::init();

    expect(session_status())->toBe(PHP_SESSION_ACTIVE);
    expect($_SESSION)->toHaveKey(csrfSecretKey());
});

test('a POST to an excepted path starts no session', function () {
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_SERVER['REQUEST_URI'] = '/webhooks/stripe';

    CSRF::config(['except' => ['/webhooks/{service}']]);
    CSRF::init();

    expect(session_status())->not()->toBe(PHP_SESSION_ACTIVE);
    expect(CSRF::verify())->toBeTrue();
});

test('lazy => false starts the session on every request', function () {
    $_SERVER['REQUEST_METHOD'] = 'GET';

    CSRF::config(['lazy' => false]);
    CSRF::init();

    expect(session_status())->toBe(PHP_SESSION_ACTIVE);
    expect($_SESSION)->toHaveKey(csrfSecretKey());
});

test('a request that waited leaves nothing behind for the next one', function () {
    $_SERVER['REQUEST_METHOD'] = 'GET';

    CSRF::init();

    // the next request in the same worker is a returning visitor
    $_COOKIE[session_name()] = 'returningvisitor';
    $_SESSION = [];

    CSRF::init();
    $first = CSRF::token();

    expect($first)->toBeString()->not()->toBe('');
    expect(CSRF::token())->toBe($first);
});
