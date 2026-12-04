<?php

namespace Leaf\Http;

/**
 * Stand-in for leafs/http's Halt when the installed version predates worker mode.
 * Behaves like the real one inside a worker: it throws instead of exiting.
 */
class Halt extends \Error
{
    public static function now(int $status = 0)
    {
        throw new static();
    }
}
