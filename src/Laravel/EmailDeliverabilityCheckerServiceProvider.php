<?php

declare(strict_types=1);

namespace URLCV\EmailDeliverabilityChecker\Laravel;

use Illuminate\Support\ServiceProvider;

class EmailDeliverabilityCheckerServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        $this->loadViewsFrom(__DIR__ . '/../../resources/views', 'email-deliverability-checker');
    }
}
