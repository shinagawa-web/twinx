#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the trap of the order in
# which nginx picks a location. An exact "=" match comes first, then the
# longest prefix; unless that prefix has "^~", the first regex in file order
# that matches wins over it. So a regex can answer a URI under a prefix, and a
# regex can never be used when an earlier one always matches first.
# On nginx each case sends a request and checks which location answered,
# showing whether the trap happens. On twinx each case runs "twinx check" and
# checks that it warns exactly when the trap happens.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(12);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

###############################################################################

# each: a name, whether it falls into the trap, the server block's locations,
# a request and the name of the location that answers it on nginx

my @cases = (
	'regex after a prefix', 1, <<'END', '/static/a.js', 'regex',
        location /static/ { return 200 "prefix"; }
        location ~ \.(js|css)$ { return 200 "regex"; }
END
	'regex before a prefix', 1, <<'END', '/images/a.png', 'regex',
        location ~* \.png$ { return 200 "regex"; }
        location /images/ { return 200 "prefix"; }
END
	'regex under a prefix', 1, <<'END', '/api/v2', 'regex',
        location /api/ { return 200 "prefix"; }
        location ~ ^/api/v2 { return 200 "regex"; }
END
	'the same regex twice', 1, <<'END', '/a.php', 'first',
        location ~ \.php$ { return 200 "first"; }
        location ~ \.php$ { return 200 "second"; }
END
	'an earlier catch-all regex', 1, <<'END', '/a.js', 'first',
        location ~ . { return 200 "first"; }
        location ~ \.js$ { return 200 "second"; }
END
	'~* before ~ of the same regex', 1, <<'END', '/a.JPG', 'first',
        location ~* \.JPG$ { return 200 "first"; }
        location ~ \.JPG$ { return 200 "second"; }
END

	'prefix with ^~', 0, <<'END', '/static/a.js', 'prefix',
        location ^~ /static/ { return 200 "prefix"; }
        location ~ \.js$ { return 200 "regex"; }
END
	'regex outside the prefix', 0, <<'END', '/static/a.js', 'prefix',
        location /static/ { return 200 "prefix"; }
        location ~ ^/api/ { return 200 "regex"; }
END
	'exact match', 0, <<'END', '/a.js', 'exact',
        location = /a.js { return 200 "exact"; }
        location ~ \.js$ { return 200 "regex"; }
END
	'location / with a regex', 0, <<'END', '/a.php', 'regex',
        location / { return 200 "prefix"; }
        location ~ \.php$ { return 200 "regex"; }
END
	'two regexes that differ', 0, <<'END', '/a.css', 'second',
        location ~ \.js$ { return 200 "first"; }
        location ~ \.css$ { return 200 "second"; }
END
	'~ before ~* of the same regex', 0, <<'END', '/a.jpg', 'second',
        location ~ \.JPG$ { return 200 "first"; }
        location ~* \.JPG$ { return 200 "second"; }
END
);

my ($right, $total) = (0, 0);
my ($warned, $trapped, $quiet, $clean) = (0, 0, 0, 0);

while (my ($name, $trap, $conf, $uri, $nginx) = splice @cases, 0, 5) {
	my $what = ($trap ? 'trap, ' : 'no trap, ') . $name;
	$total++;
	if ($twinx) {
		my $warns = check($t, $conf) ? 1 : 0;
		$trap ? $trapped++ : $clean++;
		$warned++ if $trap && $warns;
		$quiet++ if !$trap && !$warns;
		is($warns ? 'warns' : 'quiet', $trap ? 'warns' : 'quiet', $what);
		next;
	}
	start($t, $conf);
	$right++ if is(body($uri), $nginx, $what);
}

if ($twinx) {
	note("warns on $warned of $trapped in the trap, "
		. "quiet on $quiet of $clean not in it");
} else {
	note("$right of $total as expected");
}

# Test::Nginx's own checks at exit (no alerts) read the log of a server it
# started: on twinx, start it once on the last case's configuration

eval { $t->run(); } if $twinx;

###############################################################################

sub conf {
	my ($conf) = @_;
	return <<'END' . $conf . "    }\n}\n";

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8080;

END
}

sub start {
	my ($t, $conf) = @_;

	$t->stop();
	$t->write_file_expand('nginx.conf', conf($conf));
	eval { $t->run(); };
}

# whether "twinx check" warns about the order of the locations

sub check {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('nginx.conf', conf($conf));
	my $out = `cd $d && $Test::Nginx::NGINX check $d/nginx.conf 2>&1`;
	return $out =~ /^warning: location .* (answers ".*" instead of location|is never used:) /m;
}

sub body {
	my ($uri) = @_;
	my $r = http_get($uri);
	return undef unless defined $r && $r =~ /\x0d\x0a\x0d\x0a(.*)$/s;
	return $1;
}

###############################################################################
