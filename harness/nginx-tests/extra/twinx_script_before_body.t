#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use MIME::Base64;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http proxy access auth_basic limit_req rewrite/)->plan(20);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone  $uri  zone=req:1m  rate=1r/m;

    log_format  vars  '$uri $status a:$a b:$b';
    log_format  body  '$uri $http_x_a $request_body';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log   %%TESTDIR%%/vars.log  vars;
        rewrite_log  on;

        proxy_set_header  X-A  "a:$a b:$b";

        location /set/deny {
            set         $a  "${a}x";
            deny        all;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /set/basic {
            set                   $a  "${a}x";
            rewrite               ^/other  /never;
            auth_basic            $a;
            auth_basic_user_file  %%TESTDIR%%/htpasswd;
            proxy_pass            http://127.0.0.1:8081;
        }

        location /set/req {
            set         $a  "${a}x";
            limit_req   zone=req;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /if/deny {
            set         $a  "${a}x";
            if ($arg_b) {
                set         $b  "${b}$arg_b";
                add_header  X-If  $b  always;
            }
            deny        all;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /if/basic {
            set                   $a  "${a}x";
            auth_basic            closed;
            auth_basic_user_file  %%TESTDIR%%/htpasswd;
            proxy_pass            http://127.0.0.1:8081;
            if ($arg_b) {
                set         $b  "${b}$arg_b";
                add_header  X-If  $b  always;
                break;
            }
            set                   $a  "${a}y";
        }

        location /if/req {
            limit_req   zone=req;
            proxy_pass  http://127.0.0.1:8081;
            if ($arg_b) {
                set  $b  "${b}$arg_b";
            }
        }

        location /return {
            set     $a  "${a}x";
            deny    all;
            return  200  "uri:$uri:$a:";
        }

        location /rewrite {
            set      $a  "${a}x";
            deny     all;
            rewrite  ^/rewrite(.*)  /moved$1;
        }

        location /moved {
            proxy_pass  http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        access_log  %%TESTDIR%%/body.log  body;

        location / {
            proxy_pass  http://127.0.0.1:8082;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        access_log  off;

        location / {
            return  200  "uri:$uri:";
        }
    }
}

EOC

$t->write_file('htpasswd', 'user:{PLAIN}right' . "\n");

$t->run();

my $right = 'Authorization: Basic ' . encode_base64('user:right', '') . CRLF;

like(answer(post('/set/deny')), qr/ 403 /, 'set - deny');
like(answer(post('/set/basic')), qr/ 401 .*realm="x"/s, 'set - auth_basic');
like(rest('/set/req'), qr!uri:/set/req:!, 'set - limit_req passed');
like(answer(post('/set/req')), qr/ 503 /, 'set - limit_req refused');

like(answer(post('/if/deny')), qr/ 403 (?!.*X-If)/s, 'if false - deny');
like(answer(post('/if/deny?b=1')), qr/ 403 .*X-If: 1\x0d/s, 'if - deny');
like(answer(post('/if/basic?b=1')), qr/ 401 .*X-If: 1\x0d/s,
	'if - auth_basic');
like(rest('/if/req?b=1'), qr!uri:/if/req:!, 'if - limit_req passed');
like(answer(post('/if/req?b=1')), qr/ 503 /, 'if - limit_req refused');

like(rest('/set/basic/right', $right), qr!uri:/set/basic/right:!,
	'set - right password');
like(rest('/if/basic/right?b=1', $right),
	qr!X-If: 1\x0d.*uri:/if/basic/right:!s, 'if - right password');
like(rest('/if/basic/false', $right), qr!uri:/if/basic/false:!,
	'if false - right password');

like(rest('/return'), qr!uri:/return:x:!, 'return');
like(rest('/rewrite/a'), qr!uri:/moved/a:!, 'rewrite');

$t->stop();

my $vars = $t->read_file('vars.log') =~ s/:-/:/gr;

is_deeply([ $vars =~ m!^(/set.*)$!mg ], [
	'/set/deny 403 a:x b:', '/set/basic 401 a:x b:',
	'/set/req 200 a:x b:', '/set/req 503 a:x b:',
	'/set/basic/right 200 a:x b:'
], 'log - set');
is_deeply([ $vars =~ m!^(/if.*)$!mg ], [
	'/if/deny 403 a:x b:', '/if/deny 403 a:x b:1',
	'/if/basic 401 a:x b:1', '/if/req 200 a: b:1', '/if/req 503 a: b:1',
	'/if/basic/right 200 a:x b:1', '/if/basic/false 200 a:xy b:'
], 'log - if');
is_deeply([ $vars =~ m!^(/(?:return|moved).*)$!mg ],
	[ '/return 200 a:x b:', '/moved/a 200 a:x b:' ],
	'log - return and rewrite');

is($t->read_file('body.log'), <<'EOF', 'variables and body at the upstream');
/set/req a:x b: 0123456789
/if/req a: b:1 0123456789
/set/basic/right a:x b: 0123456789
/if/basic/right a:x b:1 0123456789
/if/basic/false a:xy b: 0123456789
/moved/a a:x b: 0123456789
EOF

my $log = $t->read_file('error.log');
is(() = $log =~ /"\^\/other" does not match/g, 2, 'rewrite_log - once');
is(() = $log =~ /"\^\/rewrite\(\.\*\)" matches/g, 1, 'rewrite_log - match');

sub post {
	my ($uri, $fields) = @_;
	return http("POST $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. 'Content-Length: 10' . CRLF . ($fields || '') . CRLF, start => 1);
}

sub rest {
	my ($uri, $fields) = @_;
	my $s = post($uri, $fields);
	select undef, undef, undef, 0.3;
	print $s '0123456789';
	return answer($s);
}

sub answer {
	my ($s) = @_;
	my $got = '';

	while ($got !~ /\x0d\x0a\x0d\x0a.*(?:<\/html>\x0d\x0a|uri:\S+:)/s
		&& IO::Select->new($s)->can_read(3))
	{
		$s->sysread($got, 4096, length $got) or last;
	}

	log_in($got);
	return $got;
}
