<?php

declare(strict_types=1);

use Leaf\Anchor\CSRF;

// Browsers say where a request came from in Sec-Fetch-Site, and a page cannot
// forge it. A request the browser calls same-origin needs no token.

beforeEach(function () {
    resetCsrfState();

    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }

    $_SESSION = [];
    $_SERVER['REQUEST_URI'] = '/';

    unset($_COOKIE[session_name()]);

    CSRF::config(['lazy' => true]);
});

afterEach(function () {
    unset($_COOKIE[session_name()]);
});

test('a same-origin POST passes with no token and starts no session', function () {
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_SERVER['HTTP_SEC_FETCH_SITE'] = 'same-origin';

    CSRF::init();

    expect(CSRF::verify())->toBeTrue();
    expect(session_status())->not()->toBe(PHP_SESSION_ACTIVE);
});

test('a cross-site POST still needs the token', function (string $site) {
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_SERVER['HTTP_SEC_FETCH_SITE'] = $site;

    CSRF::init();

    expect(CSRF::verify())->toBeFalse();

    $_SERVER['HTTP_X_CSRF_TOKEN'] = $_SESSION[csrfSecretKey()];

    expect(CSRF::verify())->toBeTrue();
})->with(['cross-site', 'same-site', 'none', 'anything-else']);

test('a POST with no Sec-Fetch-Site header still needs the token', function () {
    $_SERVER['REQUEST_METHOD'] = 'POST';

    CSRF::init();

    expect(CSRF::verify())->toBeFalse();
});

test('a same-origin POST with a wrong token still passes, since the token is not what is checked', function () {
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_SERVER['HTTP_SEC_FETCH_SITE'] = 'same-origin';
    $_SERVER['HTTP_X_CSRF_TOKEN'] = 'stale';

    CSRF::init();

    expect(CSRF::verify())->toBeTrue();
});

test('sameOrigin => false goes back to checking the token on every request', function () {
    CSRF::config(['sameOrigin' => false]);

    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_SERVER['HTTP_SEC_FETCH_SITE'] = 'same-origin';

    CSRF::init();

    expect(session_status())->toBe(PHP_SESSION_ACTIVE);
    expect(CSRF::verify())->toBeFalse();
});

test('rotating tokens keep checking the token on every request', function () {
    CSRF::config(['rotate' => true]);

    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_SERVER['HTTP_SEC_FETCH_SITE'] = 'same-origin';

    CSRF::init();

    expect(CSRF::verify())->toBeFalse();
});

test('a page load from a browser that sends fetch metadata gets no token and no session', function (string $site, string $mode) {
    $_SERVER['REQUEST_METHOD'] = 'GET';
    $_SERVER['HTTP_SEC_FETCH_SITE'] = $site;
    $_SERVER['HTTP_SEC_FETCH_MODE'] = $mode;

    CSRF::init();

    ob_start();
    CSRF::form();
    $output = ob_get_clean();

    expect(CSRF::token())->toBeNull();
    expect($output)->toContain('value=""');
    expect(session_status())->not()->toBe(PHP_SESSION_ACTIVE);
})->with([
    'typed address' => ['none', 'navigate'],
    'link on this site' => ['same-origin', 'navigate'],
    'link from another site' => ['cross-site', 'navigate'],
    'script on this site' => ['same-origin', 'cors'],
]);

test('a script on another site that asks for the token still gets one', function (string $site) {
    $_SERVER['REQUEST_METHOD'] = 'GET';
    $_SERVER['HTTP_SEC_FETCH_SITE'] = $site;
    $_SERVER['HTTP_SEC_FETCH_MODE'] = 'cors';

    CSRF::init();

    expect(CSRF::token())->toBeString()->not()->toBe('');
    expect(session_status())->toBe(PHP_SESSION_ACTIVE);
})->with(['cross-site', 'same-site']);

test('a browser that sends no fetch metadata still gets a token', function () {
    $_SERVER['REQUEST_METHOD'] = 'GET';

    CSRF::init();

    expect(CSRF::token())->toBeString()->not()->toBe('');
});

test('a visitor who already has a session keeps getting their token', function () {
    $_SERVER['REQUEST_METHOD'] = 'GET';
    $_SERVER['HTTP_SEC_FETCH_SITE'] = 'same-origin';
    $_SERVER['HTTP_SEC_FETCH_MODE'] = 'navigate';
    $_COOKIE[session_name()] = 'returningvisitor';

    CSRF::init();

    expect(CSRF::token())->toBeString()->not()->toBe('');
});
