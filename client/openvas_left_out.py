"""OpenVAS tests no scan of this Sentinel runs, whatever their category: the ones found by reading which sign in, write to the target, or can crash a service.
``openvas_rule`` leaves out every test of an attack category by itself; this list is on top, for the tests of other categories (and it still names attack tests).

Made from Greenbone's public community feed of 2026-12-31 (version 202612310547,
``rsync://feed.community.greenbone.net/community/vulnerability-feed/22.04/vt-data/nasl/``). ``safe_checks`` skips none of them: it skips the categories denial,
destructive attack, kill host and flood, and these are filed as attack, mixed attack or information gathering. The list was made by an AI model, not by a person: a
search by pattern over the 95,109 tests, and a reading of what it found. Not every test that runs was read: those that build and send a request of their own were,
the 6,100 that only use shared helpers were followed by a trace (60 of them, drawn at random, were read and none acted). The
reading can be wrong. A test that hides its request better is not on it, and it is no promise about the tests Greenbone adds later. A number is the last part of ``1.3.6.1.4.1.25623.1.0.N``.
"""
OID_PREFIX = '1.3.6.1.4.1.25623.1.0.'

# Signs in with a name or password it brings along, or with SQL written into a login form, or tries a real account name such as admin or root. Some of them
# also obey Greenbone's own option "Disable default account checks" (openvas.ACCOUNT_OPTIONS). 100151 is the detection of PostgreSQL over the network: it signs in as
# postgres with the password postgres.
SIGN_IN = (
    '10316 10778 10880 11160 14587 15583 16389 18210 20317 23938 80018 80053 80081 80088 96104 100022 100037 100040 100052 100053 100088 100089 100137 100139 '
    '100151 100173 100195 100288 100301 100391 100679 100721 100886 100927 103060 103372 103396 103492 103494 103530 103533 103631 103639 103667 103721 103731 '
    '103769 103798 103821 103833 103842 103862 103896 103909 103922 103931 104329 105106 105108 105177 105235 105288 105315 105318 105398 105434 105435 105443 '
    '105500 105579 105939 106085 106326 106838 107045 107152 107328 107334 108302 108528 112087 113013 113207 114072 114073 114987 140103 140104 140114 140185 '
    '140378 141944 143216 145483 145872 147196 152068 800186 800748 801012 801230 801967 801980 802076 802476 802534 803679 804166 804210 804229 804414 804417 '
    '804653 804766 805021 805506 805540 806805 808159 808183 808200 808238 809082 809335 809426 809427 810996 810997 811336 812376 813416 813607 813883 900883 '
    '900885 902052 902135 902315 902368 902432 902475 902902 902928 9999996 '
    # a second reading (2026-12-31): 100489 registers an account on an open XMPP server and signs in with it, 901215 runs a command over rsh as root, 103858 signs
    # in with what it read from the router, 106017 as root with an empty password, 803792 and 108305 use a made-up session cookie, the rest put SQL into a sign-in
    '100489 103858 103976 106017 108305 143506 802302 803006 803792 901215 902772 '
    # a third reading (2026-12-31) of every test that runs and sends something itself. 10267 is the detection of SSH: it tries a made-up name and password on every
    # SSH server, and 100259 105586 105788 106845 108350 do it when 10267 did not. 103844 (Redis) and 107040 try a default password, 108478 113763 113765 sign in over
    # rsh, rexec and rlogin, 14274 asks SNMP with "public", 141533 opens the page that signs its caller in, the rest use made-up names
    '10267 10990 14274 14773 80063 100254 100259 100517 103844 105586 105788 106845 107040 108350 108478 113763 113765 140129 141533 '
    # a fourth reading (2026-12-31), of the requests in full: a made-up or default session cookie, token, PIN or key (100246 114050 106798 108434 140443 803753
    # 100099 801069 141987), or one the target hands to anybody and the test then uses where a sign-in belongs (10755 16227 111065 146034), a request shaped to
    # get past a sign-in (10953 12078 80067 100005 117531 141061), a protected list read without signing in (103827 103828 103832), and 80025, which sends a
    # sign-in even when no login is configured
    '10755 10953 12078 16227 80025 80067 100005 100099 100246 103827 103828 103832 106798 108434 111065 113547 114050 117531 140443 141061 141987 146034 801069 '
    '803753 '
    # a fifth reading (2027-01-01), of the rest of what builds a request, in full: a session or token the target gives away (106166 143159), a shaped address
    # past a sign-in (113254 146209), a protected list read without signing in (106817 117992 141482), a made-up session id (15425), SNMP with a community
    # name (11317), a player signing on to a game server (19608), a call placed as a guest (9999993)
    '11317 15425 19608 106166 106817 113254 117992 141482 143159 146209 9999993').split()

# Uploads, creates, changes or deletes something, sends mail or a comment, or sets an option of a device. 10498 writes a file to a web server with PUT and tries to
# delete it, 140054 changes the time servers of a modem, 103172 switches power outlets, 11829 announces a false route, 106614 drops a table of dotCMS, 900816 and 900913
# reset the password of the WordPress administrator, 11139 puts SQL into every form and parameter of a site.
WRITES = (
    '10498 10772 11139 11374 11829 11852 11971 12637 13645 13646 14224 14713 19782 20009 96053 96054 100073 100250 100349 100661 100702 100760 100809 100816 100913 '
    '103133 103148 103172 103186 103188 103316 103334 103341 103359 103371 103377 103380 103395 103399 103436 103476 103496 103508 103528 103536 103547 103548 '
    '103578 103602 103626 103638 103642 103651 103668 103670 103732 103760 103790 103793 103869 103897 105029 105061 105078 105083 105084 105090 105125 105171 '
    '105251 105254 105812 105874 106006 106034 106124 106155 106236 106318 106483 106614 106651 106839 107012 107230 107237 108035 108436 111022 140041 140054 '
    '140061 140196 140376 140420 140446 141124 141350 141641 141680 141741 141751 142107 142109 143092 144018 145118 145297 147118 147770 148631 153974 200100 '
    '800793 800820 801203 801492 801564 801947 802004 802040 802043 802048 802049 802069 802128 802189 802194 802289 802293 802298 802324 802388 802423 802560 '
    '802637 802638 802639 802640 802641 802642 802643 802855 802861 802946 803009 803019 803109 803110 803340 803477 803703 803777 803866 803953 804021 804078 '
    '804110 804237 804327 804557 804651 804724 804769 804819 804823 805102 805103 805141 805154 805155 805156 805296 805326 805328 805329 805387 805473 805530 '
    '805539 805592 805602 805665 806059 806170 806806 807614 807626 809306 809731 811771 811845 811854 812040 813215 900816 900913 902519 902585 902592 902600 '
    '903313 903512 '
    # a second reading (2026-12-31): each writes a file into the web folder; 103601, 103401 and 103762 leave it there
    '103401 103582 103601 103762 145288 '
    # a third reading (2026-12-31): 146116 writes a file to a Lucee server, 108708 sends an empty PUT for the home page, 108036 sets the clock of a router, 11033 posts
    # to a newsgroup, 11134 and 105974 hand in a mail, 11080 forges a line of the mail log, 11222 writes to the terminal of root, 18225 lets the server store a file,
    # 106795 and 140285 start the set-up of the database, 100403 108524 108546 can enroll a host, a player or an agent
    '11033 11080 11134 11222 18225 100403 105974 106795 108036 108524 108546 108708 140285 146116 '
    # a fourth reading: 140076 makes the device write a backup of itself, 805001 calls an upload script that can store a file
    '140076 805001 '
    # and these run a command on the target, or a script somebody left there (12649)
    '10351 10760 12638 12649 13644 100128 113293 140086 140625 '
    # a fifth reading: commands and queries run without signing in (10613 12266 114079 141174 141391 141765), mail and sensor commands that act (10247 11889
    # 16024 96098 9000001), and the handlers that import users and wipe a printer (147455 147499)
    '10247 10613 11889 12266 16024 96098 114079 141174 141391 141765 147455 147499 9000001').split()

# Sends what ends or hangs a service that has the flaw.
CRASHES = (
    '10659 10821 10928 11075 11167 11372 11373 11540 11544 14256 14361 14707 17602 80029 100210 100223 100342 100528 100534 101016 103040 103072 103373 105188 '
    '105192 105627 106489 200050 800195 801120 802529 810773 900260 900965 902725 '
    # a third reading (2026-12-31): both send what triggers the flaw itself, in the telnet and the WINS service of Windows
    '802260 805039 '
    # a fifth reading: asks Redis for every key, which stalls a large server
    '108444').split()

OIDS = tuple(OID_PREFIX + number for number in (*SIGN_IN, *WRITES, *CRASHES))
