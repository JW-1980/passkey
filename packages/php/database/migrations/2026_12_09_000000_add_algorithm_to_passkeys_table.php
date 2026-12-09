<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Records the COSE signature algorithm of each passkey (-7 ES256, -257 RS256, -49 ML-DSA-65, ...).
 * Existing rows keep NULL: the algorithm was not recorded for them, and no value is guessed.
 */
return new class extends Migration
{
    public function getConnection(): ?string
    {
        return config('passkey.connection');
    }

    public function up(): void
    {
        $table = (string) config('passkey.tables.passkeys');
        if (Schema::connection($this->getConnection())->hasColumn($table, 'algorithm')) {
            return;
        }
        Schema::connection($this->getConnection())->table($table, function (Blueprint $table): void {
            $table->integer('algorithm')->nullable();
        });
    }

    public function down(): void
    {
        $table = (string) config('passkey.tables.passkeys');
        if (! Schema::connection($this->getConnection())->hasColumn($table, 'algorithm')) {
            return;
        }
        Schema::connection($this->getConnection())->table($table, function (Blueprint $table): void {
            $table->dropColumn('algorithm');
        });
    }
};
