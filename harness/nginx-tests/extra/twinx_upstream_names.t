#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi grpc stream/);

my @texts = (
	'proxy_pass with a port after the upstream'
		=> "events { }\nhttp { %%TEST_GLOBALS_HTTP%%\nupstream u { server 127.0.0.1:8081; }\nserver { location / {\nproxy_pass http://U:80; } } }",
	'emerg upstream "U" may not have port 80 at proxy_pass http://U:80; } } }',
	'proxy_pass with a port before the upstream'
		=> "events { }\nhttp { %%TEST_GLOBALS_HTTP%%\nserver { location / {\nproxy_pass http://u:8080/x; } }\nupstream u { server 127.0.0.1:8081; } }",
	'emerg upstream "u" may not have port 8080 at proxy_pass http://u:8080/x; } }',
	'proxy_pass with a port in another case before the upstream'
		=> "events { }\nhttp { %%TEST_GLOBALS_HTTP%%\nserver { location / {\nproxy_pass http://U:8080/x; } }\nupstream u { server 127.0.0.1:8081; } }",
	'emerg upstream "u" may not have port 8080 at proxy_pass http://U:8080/x; } }',
	'fastcgi_pass with a port'
		=> "events { }\nhttp { %%TEST_GLOBALS_HTTP%%\nupstream u { server 127.0.0.1:8081; }\nserver { location / {\nfastcgi_pass u:9000; } } }",
	'emerg upstream "u" may not have port 9000 at fastcgi_pass u:9000; } } }',
	'grpc_pass with a port'
		=> "events { }\nhttp { %%TEST_GLOBALS_HTTP%%\nupstream u { server 127.0.0.1:8081; }\nserver { location / {\ngrpc_pass grpc://u:50051; } } }",
	'emerg upstream "u" may not have port 50051 at grpc_pass grpc://u:50051; } } }',
	'stream proxy_pass with a port'
		=> "events { }\nstream {\nupstream u { server 127.0.0.1:8081; }\nserver { listen 127.0.0.1:8083;\nproxy_pass U:81; } }",
	'emerg upstream "U" may not have port 81 at proxy_pass U:81; } }',
	'stream proxy_pass with a port in another case before the upstream'
		=> "events { }\nstream {\nserver { listen 127.0.0.1:8083;\nproxy_pass U:81; }\nupstream u { server 127.0.0.1:8081; } }",
	'emerg upstream "u" may not have port 81 at proxy_pass U:81; }',
	'upstream in another case'
		=> "events { }\nhttp { %%TEST_GLOBALS_HTTP%%\nupstream Backend.invalid { server 127.0.0.1:8081; }\nserver { location / {\nproxy_pass http://BACKEND.invalid; } } }",
	'ok',
);

$t->plan(@texts / 3 + 1);
$t->write_file('error.log', '');

while (my ($name, $conf, $text) = splice @texts, 0, 3) {
	is(said($t, $conf), $text, $name);
}

$t->write_file_expand('nginx.conf', <<'EOF2');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream Backend.invalid {
        server 127.0.0.1:8081;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://BACKEND.invalid;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "backend\n";
        }
    }
}

EOF2

$t->run();

like(http_get('/'), qr/backend/, 'request through the upstream named in another case');

sub said {
	my ($t, $conf) = @_;
	my $err = checked($t, $conf);
	return 'ok' if $err =~ /test is successful/;
	return $err unless $err =~ /\[(emerg|warn)\] (?:\d+#\d+: )?(.*?) in \S*test\.conf:(\d+)$/m;
	my ($level, $text, $line) = ($1, $2, $3);
	my @lines = split /\n/, $t->read_file('test.conf');
	return "$level $text at " . ($lines[$line - 1] // '');
}

sub checked {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', "%%TEST_GLOBALS%%\n$conf\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf', '-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";

	return $t->read_file('test.err');
}
