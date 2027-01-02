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
* it is not in ``LEFT_OUT``, the pages a reading of the whole list took out, each with the reason;
* somebody read it: ``scripts/read_pages_read.json`` names the page, who read it and when.

A page of which only the last one is missing is NOT added. It goes to ``scripts/read_pages_pending.json`` with the templates that ask for it. No gate uses that
file, so a check nobody judged may not ask for the page. CI prints every such page as a warning.

``STANDARD`` adds the pages that exist only to be read, and ``SHAPES`` the two files every WordPress plugin and theme ships.

After a new nuclei-templates release: run --write, then read each pending page beside the templates that ask for it. Put one that acts or hands out secrets in
``LEFT_OUT``, name the others in a new entry of ``read_pages_read.json`` and run --write again. Nothing adds a page to that file by itself, and no option does.

--write writes the list and the pending pages; --check makes both again and exits 1 when one differs from the shipped file. Needs PyYAML.
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402

from cvengine_scanner import request_rule, template_index  # noqa: E402

FILE = request_rule.PAGES
READ = ROOT / 'scripts' / 'read_pages_read.json'  # who read which page
PENDING = ROOT / 'scripts' / 'read_pages_pending.json'  # asked for by an installed read-only template, and read by nobody
PENDING_ABOUT = ('Pages an installed read-only template asks for and nobody has read yet. No gate uses this file: a check nobody judged may not ask for them. Made by '
                 'scripts/generate_read_pages.py, which also says how a page leaves it. Each page with the templates that ask for it.')
ABOUT = ('The pages a check nobody judged may ask for (request_rule.py), matched exactly. Made by scripts/generate_read_pages.py of the Sentinel; the same file '
         'ships in the cvENGINE server. pages: an installed read-only template asks for it. standard: a page that exists only to be read. shapes: one part may be '
         'any name. noted: pages that stay although they show or do a little more on some product. held: read-only templates the server holds, so their pages do not '
         'count. left_out: pages an AI agent took out when it read the list, with the reason. Two AI agents read the list, one after the other. No person has read it yet.')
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

# Taken out by the second reading (January 1, 2027, an AI agent, each page beside the templates that ask for it): a template of ``cves`` or ``vulnerabilities``
# that proves a leak asks for the page that leaks.
READ_AGAIN = {
    '/test.txt': 'Nortek Linear eMerge E3 (door control): holds the administrator name and password in clear text (CVE-2022-31269) (the template says so)',
    '/playground': 'OpenFGA 0.1.4 to 1.13.1: the page carries the preshared API key (CVE-2026-40293) (the template says so)',
    '/render/info.html': 'pyLoad: prints the Flask configuration with SECRET_KEY, which signs every session (CVE-2024-21644) (the template says so)',
    '/solr/admin/metrics': 'Apache Solr 9.0 to 9.2: lists the environment variables of the host, where passwords and cloud keys are kept (CVE-2023-50290) (the template says so)',
    '/index.asp': 'Intelbras WIN 300 and WRN 342 routers: the page source carries the wireless password (CVE-2021-3017) (the template says so)',
    '/api/project': 'FUXA 1.3.0 (SCADA): gives the whole plant project without a sign-in: devices, addresses, scripts, connection settings (CVE-2026-47717) (the template says so)',
    '/rootDesc.xml': 'NETGEAR routers, and every UPnP router: gives the serial number, which opens the password recovery of the router (the template says so)',
    '/wp-content/plugins/wp-mail-smtp-pro/': 'WordPress mail plugins: a folder listing that names the debug log, which holds password reset links (CVE-2020-35234). Its twin easy-wp-smtp was taken out already (the template says so)',
    '/cgi-bin/info.cgi': 'D-Link NAS and cameras, and servers with a CGI test script: model and MAC address; on other servers the same name prints the environment of the web server (the template says so)',
    '/status.php': 'GLPI: runs the status checks: connects to each LDAP server with the stored account, and older versions print the server names (known of the product)',
    '/metrics': 'Prometheus exporters: many exporters do their work on this request: a speedtest exporter runs a full bandwidth test, database exporters sign in to the database. It also lists internal hosts (known of the product)',
    '/console': 'Werkzeug debugger, WebLogic: Werkzeug: a console that runs Python, whose page carries the SECRET needed to use it. WebLogic: the first request deploys the console (known of the product)',
    '/kfm/index.php': "Kae's File Manager: a file manager that can be open without a sign-in, and that creates its tables on the first request (known of the product)",
    '/api/v1/namespaces': 'Kubernetes API: names and inner addresses of namespaces, services and nodes when anonymous reading is on (the template says so)',
    '/api/v1/namespaces/default/services': 'Kubernetes API: names and inner addresses of namespaces, services and nodes when anonymous reading is on (the template says so)',
    '/api/v1/nodes': 'Kubernetes API: names and inner addresses of namespaces, services and nodes when anonymous reading is on (the template says so)',
    '/stats/summary': 'Kubernetes kubelet: node, every pod and volume by name (the template says so)',
    '/cluster-manager': 'Apache mod_cluster: every back end node with its inner address (the template says so)',
    '/mod_cluster_manager': 'Apache mod_cluster: every back end node with its inner address (the template says so)',
    '/mcm': 'Apache mod_cluster: every back end node with its inner address (the template says so)',
    '/jkstatus': 'Apache mod_jk: every worker with inner host and port; the same page switches workers off when a query is added (the template says so)',
    '/service/v1/service-details': 'CommScope Ruckus IoT Controller: DNS, gateway and system settings without a sign-in (CVE-2021-33221) (the template says so)',
    '/api/moduleInformation': 'Digital Watchdog DW Spectrum: network settings and remote addresses (CVE-2022-34534) (the template says so)',
    '/api/system': 'Sony BRAVIA signage, Graylog: network interfaces and the address of the content server (the template says so)',
    '/api/v2/info': 'Netdata: names and machine ids of all connected hosts (known of the product)',
    '/WebConsole/api/security/auth/loginServers': 'BeyondTrust: the names of the Windows domains used to sign in (the template says so)',
    '/actuator/jolokia/list': 'Jolokia: every management bean: data sources, paths, queues. The answer is several megabytes and costs the host time (known of the product)',
    '/jolokia/list': 'Jolokia: every management bean: data sources, paths, queues. The answer is several megabytes and costs the host time (known of the product)',
    '/MRTG/': 'MRTG: every measured router and line (known of the product)',
    '/mrtg/': 'MRTG: every measured router and line (known of the product)',
    '/xymon/': 'Xymon: every monitored host and what is wrong with it (known of the product)',
    '/xymon-se/xymon/': 'Xymon: every monitored host and what is wrong with it (known of the product)',
    '/webalizer/': 'Webalizer: addresses, names and referrers of visitors (known of the product)',
    '/api/queues': 'Bull Board (OpenPanel): the queued jobs with their data, which can be personal (CVE-2026-116817) (the template says so)',
    '/api/2.0/preview/mlflow/experiments/list': 'MLflow: names of experiments and the storage they write to (CVE-2023-43472) (the template says so)',
    '/api/kernels': 'Jupyter, Mage AI: ids of running kernels, which are what a client needs to talk to one (the template says so)',
    '/api/v4/projects': 'GitLab: the projects open to everyone, with names and addresses (known of the product)',
    '/_api/web/lists': 'SharePoint: the lists of a site with their metadata (the template says so)',
    '/phpminiadmin.php': 'phpMiniAdmin: with stored database settings and no password it opens the database: server, databases, tables (known of the product)',
    '/rails_admin': 'RailsAdmin: without a sign-in: number of records of every table and who changed what last (the template says so)',
    '/connectioncounts': 'Wowza Streaming Engine: names of applications and streams; a stream name can be all that protects a stream (known of the product)',
    '/eos/': 'CERN EOS storage: lists the files of the storage (the template says so)',
    '/pme/media/': 'Akkadian Provisioning Manager: folder listing with sensitive files beside it (CVE-2020-27361) (the template says so)',
}
LEFT_OUT |= READ_AGAIN

# Kept by the same reading, because a check for a version needs the page or every visitor asks for it, although it shows or does a little more on some product.
NOTED = {
    '/': 'many: the front page. On WordPress it starts due jobs (as does every dynamic WordPress page, so /wp-cron.php is refused and its effect is not). The Kong Admin API prints its settings here. Port 9100 of a printer prints any request',
    '/health': 'Spring Boot 1.x and others: the health check signs in to the mail server and asks LDAP, queue and database. Monitors do the same',
    '/healthz': 'many: as /health',
    '/wp-login.php': 'WordPress: starts due jobs; the feeds name authors',
    '/feed/': 'WordPress: starts due jobs; the feeds name authors',
    '/feed/rdf': 'WordPress: starts due jobs; the feeds name authors',
    '/wp-json/wp/v2/statuses': 'WordPress: starts due jobs; the feeds name authors',
    '/wp-json/wpadverts/v1/classifieds-types': 'WordPress: starts due jobs; the feeds name authors',
    '/wp-json/dokan/v1/products/latest': 'Dokan: product data meant for the seller only (CVE-2026-119485)',
    '/console/': 'WebLogic: the first request deploys the application, which costs time once',
    '/console/login/LoginForm.jsp': 'WebLogic: the first request deploys the application, which costs time once',
    '/uddiexplorer/': 'WebLogic: the first request deploys the application, which costs time once',
    '/h2-console/': 'H2 console: makes a session and shows the stored database address and user, not the password',
    '/h2-console/login.jsp': 'H2 console: makes a session and shows the stored database address and user, not the password',
    '/dbconsole/': 'H2 console: makes a session and shows the stored database address and user, not the password',
    '/phpldapadmin': 'phpLDAPadmin: when set to stored credentials, it signs in to LDAP with them on this page',
    '/htdocs/index.php': 'phpLDAPadmin: when set to stored credentials, it signs in to LDAP with them on this page',
    '/my.policy': 'F5 APM: opens a pending access session, which counts for a few minutes',
    '/login.php': 'Ruijie gateways: the page source holds the administrator name and password. Too common a page to drop',
    '/info': 'Docker, Spring Boot, OpenStack Swift: Docker without a sign-in: host name, cluster addresses',
    '/api/v1/info': 'Netdata: names of connected hosts. For others only the version',
    '/api': 'go2rtc, Zuul, others: path of the settings file; names of projects in the queue',
    '/api/status': 'go2rtc, Zuul, others: path of the settings file; names of projects in the queue',
    '/actuator': 'Spring Boot: lists the endpoints, not their content',
    '/portalapi/actuator': 'Spring Boot: lists the endpoints, not their content',
    '/jenkins/': 'Jenkins: names of jobs and of build agents when anonymous reading is on (CVE-2025-59474 for the sign-up page)',
    '/api/xml': 'Jenkins: names of jobs and of build agents when anonymous reading is on (CVE-2025-59474 for the sign-up page)',
    '/securityRealm/signup': 'Jenkins: names of jobs and of build agents when anonymous reading is on (CVE-2025-59474 for the sign-up page)',
    '/jenkins/securityRealm/signup': 'Jenkins: names of jobs and of build agents when anonymous reading is on (CVE-2025-59474 for the sign-up page)',
    '/whoAmI/': 'Jenkins: shows the request headers, also those a proxy adds',
    '/hangfire': 'Hangfire: when open: server names and job counts',
    '/jmx-console/': 'JBoss: when open: names of management beans, Java and system version',
    '/web-console/': 'JBoss: when open: names of management beans, Java and system version',
    '/web-console/ServerInfo.jsp': 'JBoss: when open: names of management beans, Java and system version',
    '/portal/info.jsp': 'VMware Horizon: older versions: inner names and address of the gateway (CVE-2019-5513)',
    '/themes': 'ManageEngine Desktop Central: the redirect names the inner host (CVE-2022-23779)',
    '/currentsetting.htm': 'NETGEAR: model, firmware, sign-in method, state of the line',
    '/hp/device/DeviceInformation/View': 'HP and Epson printers: serial number, name, mail address of the printer',
    '/PRESENTATION/EPSONCONNECT': 'HP and Epson printers: serial number, name, mail address of the printer',
    '/PRESENTATION/HTML/TOP/PRTINFO.HTML': 'HP and Epson printers: serial number, name, mail address of the printer',
    '/systemstatus.xml': 'Polycom: state of the device; I do not know whether it names the servers it uses',
    '/ApplicationStatus': 'Vespa, Hadoop YARN: components and state of the cluster',
    '/cluster/cluster': 'Vespa, Hadoop YARN: components and state of the cluster',
    '/arcgis/rest/services': 'ArcGIS: names of the published services',
    '/server/rest/services': 'ArcGIS: names of the published services',
    '/fmi/webd/': 'FileMaker WebDirect: can list the names of databases',
    '/home': 'Tautulli, Axyom: when open: the start page of a media server or a network manager',
    '/home.html': 'webcamXP: the page of a live camera',
    '/mobile.html': 'webcamXP: the page of a live camera',
    '/plc/webvisu.htm': 'WAGO PLC: the page is a file, but it is the operator screen of a machine',
    '/dashboard': 'Celery Flower, Lightstreamer, Airflow, Kong: when open: whatever that product shows first, such as worker names, sessions or job names',
    '/dashboard/': 'Celery Flower, Lightstreamer, Airflow, Kong: when open: whatever that product shows first, such as worker names, sessions or job names',
    '/admin': 'Celery Flower, Lightstreamer, Airflow, Kong: when open: whatever that product shows first, such as worker names, sessions or job names',
    '/admin/': 'Celery Flower, Lightstreamer, Airflow, Kong: when open: whatever that product shows first, such as worker names, sessions or job names',
    '/hoteldruid/inizio.php': 'HotelDruid: when open: the start menu of the hotel program',
    '/inizio.php': 'HotelDruid: when open: the start menu of the hotel program',
    '/ui/vropspluginui/rest/services/getstatus': 'VMware vCenter: state of a plug-in; I do not know whether the host asks another server for it',
    '/rest/api/2/screens': 'Jira: names of the forms of the tracker',
    '/kiali/api/status': 'Kiali: versions and addresses of the services it uses',
    '/website/info': 'Odoo: installed applications',
    '/api/v1/instance': 'Mastodon family: mail address of the administrator, which is published on purpose',
    '/Business/': 'Jetty and others: can be a folder listing',
    '/static/': 'Jetty and others: can be a folder listing',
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


def read_pages(log=None):
    """The pages somebody read. An entry without a name, a day and a list of pages counts for nothing."""
    log = json.loads(READ.read_text(encoding='utf-8')) if log is None else log
    return {page for row in log['readings'] if isinstance(row, dict) and str(row.get('by') or '').strip() and re.fullmatch(r'\d{4}-\d\d-\d\d', str(row.get('date') or ''))
            for page in row.get('pages') or []}


def build(templates, held, index=None, read=None):
    """``(the list, the pending pages)`` as two dicts. ``templates`` is the folder of the release, ``held`` the templates the server holds, ``read`` the pages
    somebody read."""
    index = index or template_index.load()
    asked, kept = {}, set()
    for path, entry in index['templates'].items():
        if not clean(entry, index) or path.startswith(SECRET_FOLDERS):
            continue
        if path in held:
            kept.add(path)
            continue
        file = Path(templates) / path
        if path.startswith('http/') and file.is_file():  # a template of the supplement is not in the release
            for page in asked_pages(file.read_text(encoding='utf-8')):
                if may_be_listed(page):
                    asked.setdefault(page, set()).add(path)
    unused = sorted(set(LEFT_OUT) - set(asked))
    if unused:
        raise SystemExit(f'LEFT_OUT names pages that would not be listed anyway: {" ".join(unused)}')
    fit = set(asked) - set(LEFT_OUT) - set(STANDARD)
    pages = fit & (read_pages() if read is None else set(read))
    pending = {'about': PENDING_ABOUT, 'nuclei_templates': index['nuclei_templates'], 'pages': {page: sorted(asked[page]) for page in sorted(fit - pages)}}
    return {'about': ABOUT, 'nuclei_templates': index['nuclei_templates'], 'standard': STANDARD, 'shapes': SHAPES,
            'pages': sorted(pages), 'noted': dict(sorted(NOTED.items())), 'held': sorted(kept), 'left_out': dict(sorted(LEFT_OUT.items()))}, pending


def dump(listed):
    return json.dumps(listed, indent=1, ensure_ascii=True) + '\n'


def say_pending(pending):
    """Every page nobody read, as a warning on the pull request when GitHub runs this."""
    for page, templates in pending['pages'].items():
        print(f'{"::warning title=A page nobody read::" if os.environ.get("GITHUB_ACTIONS") else "  pending: "}{page} (asked for by {", ".join(templates[:3])})')
    if pending['pages']:
        print(f'{len(pending["pages"])} pages were read by nobody. They are NOT on the list, and no check nobody judged may ask for them. Read them: see the top of this script')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--templates', required=True, help='a directory holding the pinned nuclei-templates release')
    parser.add_argument('--judgments', default='', help='web/cveFeed/data of a cvENGINE server checkout (default: the held templates the shipped list names)')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    held = held_templates(args.judgments) if args.judgments else set(json.loads(FILE.read_text(encoding='utf-8'))['held'])
    listed, pending = build(args.templates, held)
    if len(listed['pages']) < 300:  # the wrong folder gives an empty list, never a shorter one that looks right
        raise SystemExit(f'only {len(listed["pages"])} pages: {args.templates} does not hold the release')
    print(f'{listed["nuclei_templates"]}: {len(listed["pages"])} pages, {len(STANDARD)} standard ones, {len(SHAPES)} shapes, {len(LEFT_OUT)} left out, {len(listed["held"])} held templates')
    if args.write:
        FILE.write_text(dump(listed), encoding='utf-8')
        PENDING.write_text(dump(pending), encoding='utf-8')
        print(f'wrote {FILE} and {PENDING}')
    say_pending(pending)
    if args.check:
        same = FILE.read_text(encoding='utf-8') == dump(listed) and PENDING.read_text(encoding='utf-8') == dump(pending)
        print('the shipped list and the pending pages match this release' if same else 'the shipped list or the pending pages DIFFER: make them again (--write)')
        return 0 if same else 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
