#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /dev/full') unless -c '/dev/full';

my $t = Test::Nginx->new()->has(qw/http gzip stream stream_return/)->plan(9);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

error_log %%TESTDIR%%/alerts.log;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format f '$uri 0123456789 0123456789';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /plain {
            access_log %%TESTDIR%%/plain f;
            return 204;
        }
        location /variable {
            access_log %%TESTDIR%%/$arg_name f;
            return 204;
        }
        location /buffer {
            access_log %%TESTDIR%%/buffer f buffer=40;
            return 204;
        }
        location /flush {
            access_log %%TESTDIR%%/flush f buffer=4k flush=100ms;
            return 204;
        }
        location /cut {
            access_log %%TESTDIR%%/http_cut.log f;
            return 204;
        }
        location /gzip {
            access_log %%TESTDIR%%/gzip_cut.log f gzip buffer=4k flush=100ms;
            return 204;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format f 'stream 0123456789 0123456789';

    server {
        listen      127.0.0.1:8081;
        return      ok;
        access_log  %%TESTDIR%%/stream f;
    }

    server {
        listen      127.0.0.1:8082;
        return      ok;
        access_log  %%TESTDIR%%/stream_cut.log f;
    }
}

END

my $d = $t->testdir();

for my $name (qw/http_cut gzip_cut stream_cut/) {
	open my $f, '>', "$d/$name.log" or die;
	truncate($f, 2048 * 512 - 10) or die;
}

symlink('/dev/full', "$d/$_") or die for qw/plain variable buffer flush stream/;

$t->write_file('limited', "#!/bin/sh\nulimit -f 2048\nexec $Test::Nginx::NGINX \"\$@\"\n");
chmod(0755, "$d/limited") or die;
$Test::Nginx::NGINX = "$d/limited";

$t->run();

http_get($_) for qw!/plain /plain /variable?name=variable /variable?name=variable
	/buffer /buffer /buffer /flush /cut /gzip!;
stream('127.0.0.1:' . port($_))->read() for 8081, 8081, 8082;

select undef, undef, undef, 0.5;

$t->stop();
$t->write_file('error.log', '');

my @log = grep { /write\(\)/ } split /\n/, $t->read_file('alerts.log');

sub count {
	my ($re, @lines) = @_;
	return scalar grep { /\[alert\] \d+#\d+: $re/ } @lines;
}

sub full {
	my ($name) = @_;
	return qr!(?:\*\d+ )?write\(\) to "\Q$name\E" failed \(28: No space left on device\)!;
}

for my $name (qw/plain variable buffer/) {
	my $re = full("$d/$name");
	is(count(qr!$re while logging request, client: 127.0.0.1, server: localhost, request: "GET /$name!, @log),
		1, "$name once");
}

my ($flush, $stream) = (full("$d/flush"), full("$d/stream"));
is(count(qr!$flush$!, @log), 1, 'flush timer');
is(count(qr!$stream.*, client: 127.0.0.1, server: 127.0.0.1:!, @log), 1, 'stream once');

is(count(qr!\*\d+ write\(\) to "\Q$d\E/http_cut.log" was incomplete: 10 of 27 while logging request, client: !, @log),
	1, 'cut');
is(count(qr!write\(\) to "\Q$d\E/gzip_cut.log" failed$!, @log), 1, 'cut gzip');
is(count(qr!\*\d+ write\(\) to "\Q$d\E/stream_cut.log" was incomplete: 10 of 29.*, client: !, @log),
	1, 'stream cut');
is(-s "$d/http_cut.log", 2048 * 512, 'rest of the cut line dropped');
