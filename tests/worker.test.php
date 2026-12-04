<?php

declare(strict_types=1);

use Leaf\Anchor\CSRF;

if (!method_exists('Leaf\Http\Halt', 'now')) {
    require __DIR__ . '/fixtures/Halt.php';
}

beforeEach(function () {
    resetCsrfState();
});

test('a failed check ends the request without exiting the process after onError runs', function () {
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_SERVER['REQUEST_URI'] = '/transfer';

    $reported = null;

    CSRF::config([
        'onError' => function ($error) use (&$reported) {
            $reported = $error;
        },
    ]);

    expect(fn () => CSRF::validate())->toThrow(\Leaf\Http\Halt::class);
    expect($reported)->toBe('tokenNotFound');

    CSRF::config(['onError' => null]);
});
