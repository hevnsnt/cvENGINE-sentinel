#!/usr/bin/env python3
"""Make the list of pages known to be read (``cvengine_scanner/data/read_pages.json``) from the pinned nuclei-templates release.

  python3 scripts/generate_read_pages.py --templates DIR [--judgments DIR] [--write | --check]

A check nobody judged may ask only for a page of this list (``cvengine_scanner.request_rule``). The cvENGINE server ships the same file as
``web/cveFeed/data/read_pages.json``: copy it there after a change, and change the digest both test suites hold.

A page is on the list when an installed template asks for it and all of this holds:

* the template index has no reason against the template: it is read-only, sends no credential of its own and is not tagged as a check that sends some;
* the server does not hold the template: nobody found that it changes something, may change something or signs in, and it does not wait to be read. Those
  templates are named in the list (``held``), so the list can be made again without the server. ``--judgments`` reads them from the server's own files
  (``web/cveFeed/data`` of a checkout), and the server tests that the two agree;
* the template is not in ``SECRET_FOLDERS``. A template there asks for a page because nobody should be able to read it, so the page is likely to hold
  secrets (``/rom-0``, ``/elmah.axd``). A page that a template of another folder asks for as well is kept;
* the request is a GET or HEAD without a body and without a header that could change what the page does, for one fixed path;
* the word and file rules of ``request_rule`` pass it, and its last part is no name of stored data (``STORED``);
* it is not in ``LEFT_OUT``, the pages a reading of the whole list took out, each with the reason.

``STANDARD`` adds the pages that exist only to be read, and ``SHAPES`` the two files every WordPress plugin and theme ships.

After a new nuclei-templates release: regenerate, read every added line of the diff, and put a page that acts or hands out secrets in ``LEFT_OUT``.

--write writes the list; --check makes it again and exits 1 when it differs from the shipped file. Needs PyYAML.
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402

from cvengine_scanner import request_rule, template_index  # noqa: E402

FILE = request_rule.PAGES
ABOUT = ('The pages a check nobody judged may ask for (request_rule.py), matched exactly. Made by scripts/generate_read_pages.py of the Sentinel; the same file '
         'ships in the cvENGINE server. pages: an installed read-only template asks for it. standard: a page that exists only to be read. shapes: one part may be '
         'any name. held: read-only templates the server holds, so their pages do not count. left_out: pages an AI agent took out when it read the list, with the reason. '
         'No person has read the list yet.')
SECRET_FOLDERS = ('http/exposures/', 'http/misconfiguration/')
# A header that only says what the client can read. Any other one could be what makes the page safe to ask for, or what makes it act.
PLAIN_HEADERS = frozenset({'accept', 'accept-encoding', 'accept-language', 'connection', 'host', 'user-agent'})
# The last part of a page that lists people, settings or what was stored. ``/users/login`` and ``/user`` (the sign-in page of Drupal) are not meant.
STORED = re.compile(r'(?:accounts?|agents|config(?:s|uration|urations)?|devices|logs?|members|messages|orders|people|profiles?|sessions?|settings|submissions|tasks|tenants|users)(?:\.(?:html?|json|txt|xml))?', re.I)

STANDARD = {
    '/': 'the front page, which every visitor gets',
    '/index.html': 'the front page by its name',
    '/robots.txt': 'written for crawlers',
    '/sitemap.xml': 'written for crawlers',
    '/favicon.ico': 'the icon every browser asks for by itself',
    '/humans.txt': 'written to be read',
    '/security.txt': 'who to tell about a flaw',
    '/.well-known/security.txt': 'who to tell about a flaw (RFC 9116)',
    '/manifest.json': 'the web app manifest every browser reads',
    '/readme.html': 'a text file shipped with the product',
    '/readme.txt': 'a text file shipped with the product',
    '/README.md': 'a text file shipped with the product',
    '/README.txt': 'a text file shipped with the product',
    '/CHANGELOG.md': 'a text file shipped with the product',
    '/CHANGELOG.txt': 'a text file shipped with the product',
    '/LICENSE.txt': 'a text file shipped with the product',
    '/license.txt': 'a text file shipped with the product',
    '/version': 'states the version',
    '/version.txt': 'states the version',
    '/VERSION.txt': 'states the version',
    '/health': 'asked by monitors every few seconds',
    '/healthz': 'asked by monitors every few seconds',
}
SHAPES = {
    '/wp-content/plugins/*/readme.txt': 'the text file of a WordPress plugin, with its version; the web server sends it and runs nothing',
    '/wp-content/themes/*/style.css': 'the style sheet of a WordPress theme, with its version; the web server sends it and runs nothing',
}


def _out(why, pages):
    return dict.fromkeys(pages.split(), why)


LEFT_OUT = {
    **_out('it runs a script or takes an action', '''
        /admin/spider.php /bulk-profile-operation /emergency.php /fileman/asp_net/main.ashx /fileman/php/fileslist.php /ftb.imagegallery.aspx
        /functions/scripts/find_full_subnets.php /session/begin /sites/all/libraries/elfinder/connectors/php/connector.php
        /wp-content/plugins/fancy-product-designer/inc/custom-image-handler.php /core/authorize.php /api/dbstat/gettablessize /cgi-bin/ck/domenu.cgi
        /goforms/menu /goforms/rlminfo /include/downmix.inc.php /includes/mysql2i/mysql2i.func.php /addons/phpmailer/phpmailer.php'''),
    **_out('it is a console that runs commands', '/jenkins/script /script/'),
    **_out('it is the folder of a web shell', '/ALFA_DATA/alfacgiapi/ /cgi-bin/ALFA_DATA/alfacgiapi/ /wp-includes/ALFA_DATA/'),
    **_out('it hands out passwords, keys or a configuration that can hold them', '''
        /Runtime/Data/ms_admin.php /agc/vicidial_mysqli_errors.txt /api/4/args /api/settings/values /api/trpc/integration.all
        /api/v1/GetSrc /api/v1/getbaseconfig /api/v1/namespaces/default/pods /pods /api/alertmanager/grafana/config/api/v1/alerts /cgi-bin/config.exp
        /cgi-bin/videoconfiguration.cgi /components/statestore /config/authentication_page.htm /config/cam_portal.cgi /config/list /config/public /config/runtime
        /console/hawtconfig.json /controlloLogin.js /user/scripts/login_par.js /current_config/Sha1Account1 /names.nsf /plugin/CloneSite/clones.json.php
        /provider.tf /rest/V1/store/storeConfigs /roller-ui/oauthKeys.rol /roller/roller-ui/oauthKeys.rol /settings.php /settings/cluster /settings/plugins
        /bitrix/components/bitrix/map.yandex.view/settings/settings.php /v1/agent/self /wlsecurity.html /lan.html /wan.htm /hw-sys.htm /system/config_menu.htm
        /BSW_cxttongr.htm /RST_status.htm /live_mfg.html /live_mfg.shtml /login_ok.htm /login/hostinfo.cgi /login/hostinfo2.cgi /webui/device_info/device_info
        /documentation/playwright.config.js /index.astro.mjs.map /pages/index.astro.mjs.map /nifi-api/process-groups/root /wp-json/appp/v1/system-info
        /wp-json/atarim/v1/db/vc /wp-json/mcp/v1 /mockoon-admin /lnd-rest/btc/v1/getinfo'''),
    **_out('it lists people, accounts or what they wrote', '''
        /UserSelect/ /_users/_all_docs /action/usermanager.htm /activity.atom /admin/content/localgov-service-contact/content-by-owner
        /api/TeacherQuery/SearchTeacherInSiteWithPagerRecords /api/users/admin/check /api/users/search_authors /api/v1/tenants/current /api/v1/usage-report/summary
        /api/v1/users/features /asynchPeople/ /openvpn-monitor/ /pandora_console/attachment/pandora_chat.log.json.txt /players.json /rest/config/1.0/directory
        /rest/rights/ /secure/ViewUserHover.jspa /secure/popups/UserPickerBrowser.jspa /sms.json
        /trufusionPortal/jsp/internal_admin_contact_login.jsp /user/list /webdynpro/resources/sap.com/tc~rtc~coll.appl.rtc~wd_chat/Chat
        /wp-json/ultimate-security-for-woocommerce/v1/get-admin-emails
        /wp-json/tribe/events/v1/organizers /wp-json/tribe/events/v1/venues /wp-json/rps_result/v1/route/student_fields /wp-json/lp/v1/orders/statistic'''),
    **_out('it hands out logs, files or other stored data', '''
        /_all_dbs /ajax/telemetry.php /glpi/ajax/telemetry.php /api/scrape/kube-system /api/v1.0/web/retained-data /api/v1/GetDevice /api/v1/consolidated-api/view
        /api/v3.1/faqs /api/v4.0/faqs /assets/app-data.json /category_view.php /folder_view.php /ccm/system/dialogs/file/usage/1
        /index.php/ccm/system/dialogs/file/usage/1 /cgi-bin/guestimage.html /cgi-bin/log.cgi /clusters/local /cucm-uds/servers /data/
        /data/model/custom_model_path/recruit.filelist.txt /defaultroot/officeserverservlet /excel.php /pos-kasir-php/excel.php /flatpress/fp-content/ /fp-content/
        /html/device-id /html/repository /js/log.js /manage/getLibRawFileOnePage /mediation/domains /metrics/v1/mbeans /mgmt/tm/sys/management-ip /net/net/net.html
        /nmc/rpc/log_getfile /papi/em/transform/getEmDsList /properties-list.php /report/ /skServer/serialports /v1/metadata /view/viewer_index.shtml
        /wp-content/plugins/easy-wp-smtp/ /wp-content/plugins/quttera-web-malware-scanner/quttera_wp_report.txt
        /wp-json/ldlms/v1/sfwd-quiz /wp-json/lp/v1/material/item-materials/1 /wp-json/mapp/v1/maps/1 /wp-json/wp/v2/asked-question
        /wp-json/wp/v2/eablocks/ea_appointments/ /wp-json/wp/v2/lesson/1 /wp-json/wp/v2/pronamic_submission /wp-json/wp/v2/sfwd-question /wp-json/wp/v2/wprm_recipe
        /xwiki/rest/wikis/xwiki/spaces/Main/pages/WebHome/history'''),
    **_out('nobody could say what it does', '''
        /about_state /admin/folder.do /api/auth /api/providers /api/sys /authenticationserverservlet /cgi-bin/cgi /controlplane /demo /demo/ /final/ /free_time.cgi /ghost/preview
        /index.php/interact.sh /lander /ldlogon.dll /mpl/1234 /oam/server/opensso/sessionservice /overview.asp /plugin /position.js /web/thanks'''),
}


def held_templates(directory):
    """The templates the server holds, out of its own files: judged to change something or to be unsure, signing in, or not read yet."""
    base = Path(directory)

    def rows(name):
        return json.loads((base / name).read_text(encoding='utf-8'))['templates']
    judged = {path for path, row in rows('template_judgments.json').items() if row.get('verdict') != 'does not change'}
    return judged | set(rows('template_logins.json')) | set(rows('template_unread.json'))


def clean(entry, index):
    return not any(template_index.reason(entry, verdict, index) for verdict in template_index.VERDICTS)


def _headers_plain(names):
    return {str(name).strip().lower() for name in names} <= PLAIN_HEADERS


def _raw_path(raw):
    """The path of a raw GET or HEAD that has no body and no telling header, else None."""
    head, _blank, body = str(raw).replace('\r\n', '\n').strip('\n').partition('\n\n')
    lines = head.split('\n')
    found = re.fullmatch(r'(?:GET|HEAD) (\S+) HTTP/1\.[01]', lines[0].strip())
    if not found or body.strip() or not _headers_plain(line.partition(':')[0] for line in lines[1:]):
        return None
    return found.group(1)


def asked_pages(text):
    """The fixed pages a template asks for with a plain GET or HEAD."""
    doc = yaml.load(text, Loader=getattr(yaml, 'CSafeLoader', yaml.SafeLoader))
    found = set()
    for block in [*(doc.get('http') or []), *(doc.get('requests') or [])] if isinstance(doc, dict) else []:
        if block.get('method', 'GET') in request_rule.METHODS and not block.get('body') and _headers_plain(block.get('headers') or {}):
            found |= {str(path) for path in block.get('path') or []}
        found |= {path for path in map(_raw_path, block.get('raw') or []) if path}
    return {request_rule.page_of(path) for path in found}


def may_be_listed(page):
    return not request_rule.shape_problem(page) and not STORED.fullmatch(page.rstrip('/').rsplit('/', 1)[-1])


def build(templates, held, index=None):
    """The list as a dict. ``templates`` is the folder of the release, ``held`` the templates the server holds."""
    index = index or template_index.load()
    pages, kept = set(), set()
    for path, entry in index['templates'].items():
        if not clean(entry, index) or path.startswith(SECRET_FOLDERS):
            continue
        if path in held:
            kept.add(path)
            continue
        file = Path(templates) / path
        if path.startswith('http/') and file.is_file():  # a template of the supplement is not in the release
            pages |= {page for page in asked_pages(file.read_text(encoding='utf-8')) if may_be_listed(page)}
    unused = sorted(set(LEFT_OUT) - pages)
    if unused:
        raise SystemExit(f'LEFT_OUT names pages that would not be listed anyway: {" ".join(unused)}')
    return {'about': ABOUT, 'nuclei_templates': index['nuclei_templates'], 'standard': STANDARD, 'shapes': SHAPES,
            'pages': sorted(pages - set(LEFT_OUT) - set(STANDARD)), 'held': sorted(kept), 'left_out': dict(sorted(LEFT_OUT.items()))}


def dump(listed):
    return json.dumps(listed, indent=1, ensure_ascii=True) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--templates', required=True, help='a directory holding the pinned nuclei-templates release')
    parser.add_argument('--judgments', default='', help='web/cveFeed/data of a cvENGINE server checkout (default: the held templates the shipped list names)')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    held = held_templates(args.judgments) if args.judgments else set(json.loads(FILE.read_text(encoding='utf-8'))['held'])
    listed = build(args.templates, held)
    if len(listed['pages']) < 300:  # the wrong folder gives an empty list, never a shorter one that looks right
        raise SystemExit(f'only {len(listed["pages"])} pages: {args.templates} does not hold the release')
    print(f'{listed["nuclei_templates"]}: {len(listed["pages"])} pages, {len(STANDARD)} standard ones, {len(SHAPES)} shapes, {len(LEFT_OUT)} left out, {len(listed["held"])} held templates')
    if args.write:
        FILE.write_text(dump(listed), encoding='utf-8')
        print(f'wrote {FILE}')
    if args.check:
        same = FILE.read_text(encoding='utf-8') == dump(listed)
        print('the shipped list matches this release' if same else 'the shipped list DIFFERS: make it again and read every added page')
        return 0 if same else 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
