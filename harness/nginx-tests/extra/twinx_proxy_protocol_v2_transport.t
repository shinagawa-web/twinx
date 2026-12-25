#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http realip stream stream_return stream_realip mail pop3/)
	->plan(36);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080 proxy_protocol;
        server_name  localhost;

        set_real_ip_from  127.0.0.1;
        real_ip_header    proxy_protocol;

        location / {
            return 200 "[$proxy_protocol_addr] [$remote_addr]";
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            add_header Auth-Status "[$http_proxy_protocol_addr] [$http_client_ip]";
            return 200;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen            127.0.0.1:8082 proxy_protocol;
        set_real_ip_from  127.0.0.1;
        return            "[$proxy_protocol_addr] [$remote_addr]";
    }
}

mail {
    auth_http  http://127.0.0.1:8081/;

    server {
        listen            127.0.0.1:8083 proxy_protocol;
        protocol          pop3;
        set_real_ip_from  127.0.0.1;
    }
}

EOF

$t->run();

my $v4 = pack('C8n2', 192, 0, 2, 1, 192, 0, 2, 2, 1234, 5678);
my $v6 = pack('H64n2', '20010db8' . '0' x 23 . '1' . '20010db8' . '0' x 23
	. '2', 1234, 5678);

check(0x11, $v4, '[192.0.2.1] [192.0.2.1]', 'stream over ipv4');
check(0x21, $v6, '[2001:db8::1] [2001:db8::1]', 'stream over ipv6');

for my $type (0x10, 0x12, 0x13, 0x20, 0x22) {
	my $name = sprintf '0x%02x', $type;
	check($type, $type < 0x20 ? $v4 : $v6, '[] [127.0.0.1]', $name);
	check($type, 'abcd', '[] [127.0.0.1]', "$name short");
}

sub check {
	my ($type, $body, $want, $name) = @_;
	my $head = "\r\n\r\n\0\r\nQUIT\n" . pack('CCn', 0x21, $type, length $body)
		. $body;
	my $request = 'GET / HTTP/1.0' . CRLF . 'Host: localhost' . CRLF . CRLF;

	is(found(8080, $head . $request), $want, "$name, http");
	is(found(8082, $head), $want, "$name, stream");
	is(found(8083, $head, 'USER u' . CRLF, 'PASS p' . CRLF), $want, "$name, mail");
}

sub found {
	my ($port, @data) = @_;
	my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1:' . port($port))
		or die "Can't connect: $!\n";
	local $SIG{PIPE} = 'IGNORE';
	my $r = '';
	for (@data) {
		$s->syswrite($_);
		$r = '';
		while ($r !~ /\[\S*\] \[\S*\]|^\+OK.*\n/ && IO::Select->new($s)->can_read(5)) {
			$s->sysread($r, 1024, length $r) or last;
		}
	}
	return $r =~ /(\[\S*\] \[\S*\])/ ? $1 : 'closed';
}
