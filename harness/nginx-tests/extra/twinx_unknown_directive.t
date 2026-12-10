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

my @places = ('main', 'events', 'http', 'http upstream', 'http server',
	'http location', 'stream', 'stream upstream', 'stream server', 'mail',
	'mail server');

my $t = Test::Nginx->new()
	->has(qw/http proxy stream mail imap/)->plan(1 + @places);

my $d = $t->testdir();

$t->write_file('error.log', '');

like(said($t, ''), qr/test is successful/, 'no unknown directive');

for my $place (@places) {
	my $line = written($t, $place);
	like(said($t, $place),
		qr/\[emerg\] (?:\d+#\d+: )?unknown directive "nosuch_directive" in \Q$d\E\/test\.conf:$line$/m,
		"unknown directive in $place");
}

sub conf {
	my ($place) = @_;

	my $conf = <<'EOF';
%%TEST_GLOBALS%%
# main
events {
    # events
}
http {
    %%TEST_GLOBALS_HTTP%%
    # http
    upstream u {
        server 127.0.0.1:8081;
        # http upstream
    }
    server {
        listen 127.0.0.1:8080;
        # http server
        location / {
            proxy_pass http://u;
            # http location
        }
    }
}
stream {
    # stream
    upstream s {
        server 127.0.0.1:8081;
        # stream upstream
    }
    server {
        listen 127.0.0.1:8082;
        proxy_pass s;
        # stream server
    }
}
mail {
    auth_http 127.0.0.1:8080;
    # mail
    server {
        listen 127.0.0.1:8143;
        protocol imap;
        # mail server
    }
}
EOF

	$conf =~ s/# \Q$place\E$/nosuch_directive 1;/m if $place;
	return $conf;
}

sub written {
	my ($t, $place) = @_;

	$t->write_file_expand('test.conf', conf($place));

	my @lines = split /\n/, $t->read_file('test.conf');
	my ($at) = grep { $lines[$_] =~ /nosuch_directive/ } 0 .. $#lines;
	return $at + 1;
}

sub said {
	my ($t, $place) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', conf($place));

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf',
			'-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";

	return $t->read_file('test.err');
}
