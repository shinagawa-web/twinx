#!/usr/bin/perl

use warnings;
use strict;

use Test::More;
use Digest::MD5 qw/md5_base64/;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http rewrite split_clients secure_link/)->plan(23);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    split_clients $x $x {
        50%  one;
        *    two;
    }

    split_clients a$b $a {
        50%  one;
        *    two;
    }

    split_clients b$a $b {
        50%  one;
        *    two;
    }

    split_clients $document_root $s {
        50%  one;
        *    two;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /self {
            error_log %%TESTDIR%%/self.log;
            return 200 "x=$x.";
        }

        location /pair {
            error_log %%TESTDIR%%/pair.log;
            return 200 "a=$a b=$b.";
        }

        location /link {
            error_log %%TESTDIR%%/link.log;
            secure_link $secure_link;
            secure_link_md5 $uri;
            return 200 "link=$secure_link.";
        }

        location /twice {
            error_log %%TESTDIR%%/twice.log;
            secure_link $secure_link$secure_link;
            secure_link_md5 $uri;
            return 200 "link=$secure_link.";
        }

        location /md5 {
            error_log %%TESTDIR%%/md5.log;
            secure_link $arg_h;
            secure_link_md5 $secure_link$uri;
            return 200 "link=$secure_link.";
        }

        location /root {
            error_log %%TESTDIR%%/root.log;
            root $request_filename;
            return 200 "$request_filename";
        }

        location /root/file {
            error_log %%TESTDIR%%/root_file.log;
            root $request_filename;
        }

        location /alias/ {
            error_log %%TESTDIR%%/alias.log;
            alias $request_filename;
            return 200 "$request_filename";
        }

        location /alias/file/ {
            error_log %%TESTDIR%%/alias_file.log;
            alias $request_filename;
        }

        location /split {
            error_log %%TESTDIR%%/split.log;
            root /srv/$s;
            return 200 "$document_root $s.";
        }

        location /split/file {
            error_log %%TESTDIR%%/split_file.log;
            root /srv/$s;
        }
    }
}

EOF

$t->run();

my $d = $t->testdir();

like(http_get('/self'), qr/ 200 .*x=one\.$/s, 'split_clients of itself');
like(http_get('/pair'), qr/ 200 .*a=one b=two\.$/s,
	'split_clients of each other');
like(http_get('/link'), qr/ 200 .*link=\.$/s, 'secure_link of itself');
like(http_get('/twice'), qr/ 200 .*link=\.$/s, 'secure_link of itself twice');
like(http_get('/md5?h=' . md5_base64url('/md5')), qr/ 200 .*link=1\.$/s,
	'secure_link in its md5');
like(http_get('/root'), qr/ 200 .*\Q$d\E\/(?:\/root){100}$/s, 'root of itself');
like(http_get('/root/file'), qr/ 404 /, 'root of itself, a file');
like(http_get('/alias/u'), qr/ 200 .*\Q$d\E\/u{100}$/s, 'alias of itself');
like(http_get('/alias/file/u'), qr/ 404 /, 'alias of itself, a file');
like(http_get('/split'), qr/ 200 .*\/srv\/one one\.$/s,
	'split_clients of the root it names');
like(http_get('/split/file'), qr/ 404 /,
	'split_clients of the root it names, a file');

$t->stop();

is(cycles($t, 'self'), '', 'no line, split_clients of itself');
is(cycles($t, 'pair'), '', 'no line, split_clients of each other');
is(cycles($t, 'link'), 'secure_link secure_link', 'lines, secure_link');
is(cycles($t, 'twice'), 'secure_link ' x 3 . 'secure_link',
	'lines, secure_link twice');
is(cycles($t, 'md5'), 'arg_h arg_h', 'lines, secure_link_md5');
is(cycles($t, 'root'), 'request_filename request_filename', 'lines, root');
like(cycles($t, 'root_file'), qr/^request_filename( request_filename)+$/,
	'lines, root, a file');
is(cycles($t, 'alias'), 'request_filename request_filename', 'lines, alias');
like(cycles($t, 'alias_file'), qr/^request_filename( request_filename)+$/,
	'lines, alias, a file');
is(cycles($t, 'split'), '', 'no line, split_clients of the root');
is(cycles($t, 'split_file'), '', 'no line, split_clients of the root, a file');

like($t->read_file('link.log'), qr/\[error\] .*cycle while evaluating variable "secure_link", client: 127\.0\.0\.1, server: localhost, request: "GET \/link HTTP\/1\.0", host: "localhost"/,
	'the line');

sub cycles {
	my ($t, $name) = @_;
	return join ' ', $t->read_file("$name.log")
		=~ /cycle while evaluating variable "(\w+)"/g;
}

sub md5_base64url {
	my $hash = md5_base64(@_);
	$hash =~ tr!+/!-_!;
	return $hash;
}
