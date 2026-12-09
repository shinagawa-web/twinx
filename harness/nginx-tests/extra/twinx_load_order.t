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

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy stream stream_ssl limit_req/)->plan(22);

$t->write_file_expand('later.conf', <<'END');

%%TEST_GLOBALS%%

error_log /nonexistent/twinx-load-order/e.log;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    load_order_unknown;
}
END

$t->write_file_expand('zone.conf', <<'END');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone $uri zone=huge:1000000000m rate=1r/s;
    access_log /nonexistent/twinx-load-order/a.log;
}
END

$t->write_file_expand('tls_later.conf', <<'END');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8443 ssl;
        ssl_certificate /nonexistent/twinx-load-order/a.crt;
        ssl_certificate_key /nonexistent/twinx-load-order/a.key;
    }

    server {
        listen 127.0.0.1:8080;
        load_order_unknown;
    }
}
END

$t->write_file_expand('tls_block.conf', <<'END');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8443 ssl;
        ssl_certificate /nonexistent/twinx-load-order/a.crt;
        ssl_certificate_key /nonexistent/twinx-load-order/a.key;
    }
}

stream {
    load_order_unknown;
}
END

$t->write_file_expand('tls_dhparam.conf', <<'END');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8443 ssl;
        ssl_dhparam /nonexistent/twinx-load-order/dh.pem;
        ssl_certificate /nonexistent/twinx-load-order/a.crt;
        ssl_certificate_key /nonexistent/twinx-load-order/a.key;
    }
}
END

$t->write_file_expand('tls_proxy.conf', <<'END');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8080;

        location / {
            proxy_pass https://127.0.0.1:8081;
            proxy_ssl_verify on;
            proxy_ssl_trusted_certificate /nonexistent/twinx-load-order/ca.crt;
        }
    }

    server {
        listen 127.0.0.1:8443 ssl;
        ssl_certificate /nonexistent/twinx-load-order/a.crt;
        ssl_certificate_key /nonexistent/twinx-load-order/a.key;
    }
}
END

$t->write_file_expand('tls_stream.conf', <<'END');

%%TEST_GLOBALS%%

events {
}

stream {
    server {
        listen 127.0.0.1:8443 ssl;
        ssl_certificate /nonexistent/twinx-load-order/s.crt;
        ssl_certificate_key /nonexistent/twinx-load-order/s.key;
        proxy_pass 127.0.0.1:8081;
    }

    server {
        listen 127.0.0.1:8082;
        proxy_pass 127.0.0.1:8081;
        proxy_ssl on;
        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate /nonexistent/twinx-load-order/sca.crt;
    }
}
END

$t->write_file_expand('tls_command.conf', <<'END');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8443 ssl;
        ssl_reject_handshake on;
        ssl_conf_command LoadOrderBogus 1;
        ssl_dhparam /nonexistent/twinx-load-order/dh.pem;
    }
}
END

$t->write_file_expand('syslog.conf', <<'END');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8080;
        access_log syslog:server=twinx-load-order.invalid;
    }

    server {
        listen 127.0.0.1:8081;
        ssl_certificate /nonexistent/twinx-load-order/a.crt;
        ssl_certificate_key /nonexistent/twinx-load-order/a.key;

        location / {
            send_lowat 1k;
        }
    }
}
END

$t->write_file_expand('module.conf', <<'END');

load_module /nonexistent/twinx-load-order/m.so;

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8080;

        location / {
            send_lowat 1k;
        }
    }
}
END

$t->write_file_expand('host_key.conf', <<'END');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8080;
        quic_host_key /nonexistent/twinx-load-order/host.key;
    }

    server {
        listen 127.0.0.1:8443 ssl;
        ssl_certificate /nonexistent/twinx-load-order/a.crt;
        ssl_certificate_key /nonexistent/twinx-load-order/a.key;

        location / {
            send_lowat 1k;
        }
    }
}
END

$t->write_file('error.log', '');

my $d = $t->testdir();

my ($code, $out, $err) = nginx('-c', 'later.conf', '-t');
like($err, qr/\[emerg\] unknown directive "load_order_unknown" in \Q$d\E\/later\.conf:\d+$/m,
	'a later reading error wins over a log file');
unlike($err, qr/open\(\) "\/nonexistent/, 'the log file is not opened');

($code, $out, $err) = nginx('-c', 'zone.conf', '-t');
like($err, qr/\[emerg\] open\(\) "\/nonexistent\/twinx-load-order\/a\.log" failed/m,
	'a log file opens before a shared memory zone');
unlike($err, qr/mmap/, 'the zone is not mapped');

($code, $out, $err) = nginx('-c', 'tls_later.conf', '-t');
like($err, qr/\[emerg\] unknown directive "load_order_unknown" in \Q$d\E\/tls_later\.conf:\d+$/m,
	'a later reading error in http wins over a server certificate');
unlike($err, qr/a\.crt/, 'the server certificate is not loaded');

($code, $out, $err) = nginx('-c', 'tls_block.conf', '-t');
like($err, qr/\[emerg\] .*"\/nonexistent\/twinx-load-order\/a\.crt"/m,
	'a server certificate loads when http ends');
unlike($err, qr/load_order_unknown/, 'the later block is not read');

($code, $out, $err) = nginx('-c', 'tls_dhparam.conf', '-t');
like($err, qr/\[emerg\] .*"\/nonexistent\/twinx-load-order\/a\.crt"/m,
	'a certificate loads before dhparam');
unlike($err, qr/dh\.pem/, 'dhparam is not loaded');

($code, $out, $err) = nginx('-c', 'tls_proxy.conf', '-t');
like($err, qr/\[emerg\] .*"\/nonexistent\/twinx-load-order\/a\.crt"/m,
	'server certificates load before proxy certificates');
unlike($err, qr/ca\.crt/, 'the proxy certificate is not loaded');

($code, $out, $err) = nginx('-c', 'tls_stream.conf', '-t');
like($err, qr/\[emerg\] .*"\/nonexistent\/twinx-load-order\/sca\.crt"/m,
	'stream proxy certificates load before stream server certificates');
unlike($err, qr/s\.crt"/, 'the stream server certificate is not loaded');

($code, $out, $err) = nginx('-c', 'tls_command.conf', '-t');
like($err, qr/\[emerg\] .*\/nonexistent\/twinx-load-order\/dh\.pem/m,
	'dhparam loads before ssl_conf_command');
unlike($err, qr/LoadOrderBogus/, 'ssl_conf_command is not applied');

($code, $out, $err) = nginx('-c', 'syslog.conf', '-t');
like($err, qr/\[emerg\] host not found in syslog server "twinx-load-order\.invalid" in \Q$d\E\/syslog\.conf:\d+$/m,
	'a syslog host fails at its directive');
unlike($err, qr/send_lowat|a\.crt/, 'reading stops at the syslog directive');

($code, $out, $err) = nginx('-c', 'module.conf', '-t');
like($err, qr/\[emerg\] dlopen\(\) "\/nonexistent\/twinx-load-order\/m\.so" failed .* in \Q$d\E\/module\.conf:\d+$/m,
	'a module fails at its directive');
unlike($err, qr/send_lowat/, 'reading stops at load_module');

SKIP: {
skip 'no http_v3', 2 unless $t->has_module('http_v3');

($code, $out, $err) = nginx('-c', 'host_key.conf', '-t');
like($err, qr/\[emerg\] .*"\/nonexistent\/twinx-load-order\/host\.key" failed .* in \Q$d\E\/host_key\.conf:\d+$/m,
	'a quic host key fails at its directive');
unlike($err, qr/send_lowat|a\.crt/, 'reading stops at quic_host_key');

}

sub nginx {
	my (@args) = @_;

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', "$d/out";
		open STDERR, '>', "$d/err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-e', 'signal.log', @args)
			or POSIX::_exit(127);
	}

	for (1 .. 500) {
		if (waitpid($pid, WNOHANG) == $pid) {
			return ($? >> 8, map {
				open my $fh, '<', "$d/$_" or die "Can't open $d/$_: $!";
				local $/;
				scalar(<$fh>) // "";
			} qw/out err/);
		}
		select undef, undef, undef, 0.01;
	}

	kill 'KILL', $pid;
	waitpid($pid, 0);
	return (-1, '', '');
}
