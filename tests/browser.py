from playwright.sync_api import sync_playwright
from test_panel import Panel
from urllib.parse import urlsplit
import sys
t=Panel()
t.setUp()
try:
 with sync_playwright() as p:
    browser=p.chromium.launch()
    page=browser.new_page()
    page.set_default_timeout(3000)
    errors=[]
    page.on('pageerror',lambda e: errors.append(str(e)))
    def route(r):
        url=urlsplit(r.request.url)
        if url.hostname!='local.test':
            return r.abort()
        res=t.api.request(r.request.method,url.path,content=r.request.post_data,headers={'content-type':'application/json'})
        if res.status_code>=400: print(url.path,res.status_code,res.text[:100])
        r.fulfill(status=res.status_code,body=res.content,content_type=res.headers['content-type'])
    page.route('**/*',route)
    page.goto('http://local.test/')
    page.add_style_tag(content='.hidden {display:none!important} .modal-backdrop:not(.hidden){position:fixed;inset:0;z-index:100;background:#162035;color:white} .panel-card{overflow:auto;max-height:95vh}')
    page.click('[data-tab=clients]')
    page.click('#clientsTbody .jn-action')
    page.fill('#planEnd','2040-05-12')
    page.fill('#planLimit','23.125')
    page.click('#savePlanBtn')
    page.wait_for_selector('#planModal.hidden',state='attached')
    assert t.client()['limit_gb']==23.125
    page.wait_for_function("document.querySelector('#clientsTbody').innerText.includes('2040-05-12')")
    page.click('#clientsTbody .jn-action')
    page.get_by_text('−7 days',exact=True).click()
    page.click('#savePlanBtn')
    page.wait_for_function("document.querySelector('#clientsTbody').innerText.includes('2040-05-05')")
    page.click('[data-tab=ssh]')
    page.click('#sshUsersTbody .jn-action:first-child')
    page.fill('#planEnd','2041-06-01')
    page.fill('#planLimit','0.25')
    page.click('#savePlanBtn')
    page.wait_for_function("document.querySelector('#sshUsersTbody').innerText.includes('2041-06-01')")
    from panel.accounts import get
    assert get(1)['limit_gb']==.25
    page.goto('http://local.test/usage/'+get(1)['usage_token'])
    assert page.inner_text('#quota')=='of 0.25 GB'
    print('Browser flow passed. Errors:',errors)
    assert not errors
    browser.close()
finally:
 t.doCleanups()
