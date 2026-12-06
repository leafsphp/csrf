<?php

namespace Leaf;

/**
 * Stand-in for Leaf's Config when leafs/leaf is not installed. The worker
 * tests only need to switch worker mode on and off.
 */
class Config
{
    protected static array $context = [];

    public static function set($key, $value = null): void
    {
        static::$context[$key] = $value;
    }

    public static function getStatic($key)
    {
        return static::$context[$key] ?? null;
    }
}
