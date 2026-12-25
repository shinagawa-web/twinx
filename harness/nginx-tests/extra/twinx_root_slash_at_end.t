#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite map/)->plan(12);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $uri $dir {
        default %%TESTDIR%%/www;
    }

    map $uri $slashed {
        default %%TESTDIR%%/www/;
    }

    add_header X-Root $document_root;
    add_header X-File $request_filename;
    add_header X-Real $realpath_root;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /fixed {
            root %%TESTDIR%%/www/;
            return 204;
        }
        location /several {
            root %%TESTDIR%%/www///;
            return 204;
        }
        location /slash {
            root /;
            return 204;
        }
        location /relative {
            root www/;
            return 204;
        }
        location /var {
            root $dir/;
            return 204;
        }
        location /inside {
            root %%TESTDIR%%/${arg_d}/;
            return 204;
        }
        location /value {
            root $slashed;
            return 204;
        }
        location /alias/ {
            alias %%TESTDIR%%/www/;
            return 204;
        }
        location /f.txt {
            root %%TESTDIR%%/www/;
        }
        location /missing {
            root %%TESTDIR%%/www/;
        }
        location /missing/several {
            root %%TESTDIR%%/www//;
        }
    }
}

END

my $d = $t->testdir();

mkdir("$d/www");
$t->write_file('www/f.txt', 'F');

$t->run();

is(names($d, '/fixed'), 'D/www D/www/fixed D/www', 'fixed root');
is(names($d, '/several'), 'D/www// D/www///several D/www', 'several slashes');
is(names($d, '/slash'), ' /slash /', 'root of one slash');
is(names($d, '/relative'), 'D/www D/www/relative D/www', 'relative root');
is(names($d, '/var'), 'D/www D/www/var D/www', 'root of a variable');
is(names($d, '/inside?d=www'), 'D/www D/www/inside D/www',
	'variable inside the root');
is(names($d, '/value'), 'D/www/ D/www//value D/www',
	'slash in the value of a variable');
is(names($d, '/alias/x'), 'D/www/ D/www/x D/www', 'alias');

like(http_get('/f.txt'), qr/200 OK.*\x0d\x0a\x0d\x0aF$/s, 'file');

http_get('/missing');
http_get('/missing/several');

$t->stop();

my $log = $t->read_file('error.log');

like($log, qr!open\(\) "\Q$d\E/www/missing" failed!, 'error log');
like($log, qr!open\(\) "\Q$d\E/www//missing/several" failed!,
	'error log, several slashes');
unlike($log, qr!"\Q$d\E/www//missing"!, 'error log, no slash added');

sub names {
	my ($dir, $uri) = @_;
	my $r = http_get($uri);
	my $names = join ' ', map { $r =~ /^X-$_: (.*?)\x0d?$/m ? $1 : '' }
		qw/Root File Real/;
	$names =~ s/\Q$dir\E/D/g;
	return $names;
}
