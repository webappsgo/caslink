//go:build e2e

package e2e

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
	commonformat "github.com/webappsgo/caslink/src/common/format"
)

//go:embed vendor/axe.min.js
var axeCore string

type pageLayoutScenario struct {
	path      string
	client    *http.Client
	status    int
	bearer    string
	gallery   bool
	direction string
	stress    bool
}

type pageLayoutReport struct {
	Language    string   `json:"language"`
	Direction   string   `json:"direction"`
	Timezone    string   `json:"timezone"`
	DateFormat  string   `json:"dateFormat"`
	TimeFormat  string   `json:"timeFormat"`
	Theme       string   `json:"theme"`
	Background  string   `json:"background"`
	Width       int      `json:"width"`
	ScrollWidth int      `json:"scrollWidth"`
	Outside     []string `json:"outside"`
	Unlabeled   []string `json:"unlabeled"`
	EmptySelect []string `json:"emptySelect"`
	RawText     []string `json:"rawText"`
	IconNames   []string `json:"iconNames"`
	Overlaps    []string `json:"overlaps"`
	ZeroGaps    []string `json:"zeroGaps"`
	Invalid     []string `json:"invalid"`
	ButtonGaps  []string `json:"buttonGaps"`
	Timestamps  []struct {
		Text     string `json:"text"`
		Datetime string `json:"datetime"`
	} `json:"timestamps"`
	Custom        []string `json:"custom"`
	Uncatalogued  []string `json:"uncatalogued"`
	HitAreas      []string `json:"hitAreas"`
	HeroAlignment []string `json:"heroAlignment"`
	Drawer        []string `json:"drawer"`
	Gallery       []string `json:"gallery"`
	CLS           float64  `json:"cls"`
	CLSDetails    []string `json:"clsDetails"`
}

func runPageLayoutConformance(t *testing.T, scenarios []pageLayoutScenario) {
	t.Helper()
	cdp := strings.TrimRight(os.Getenv("E2E_CDP_URL"), "/")
	if cdp == "" {
		t.Fatal("E2E_CDP_URL is required")
	}
	response, err := (&http.Client{Timeout: 10 * time.Second}).Get(cdp + "/json/version")
	if err != nil {
		t.Fatalf("query Chromium CDP: %v", err)
	}
	var version struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	err = json.NewDecoder(response.Body).Decode(&version)
	response.Body.Close()
	if err != nil || version.WebSocketDebuggerURL == "" {
		t.Fatalf("Chromium websocket URL is missing: %v", err)
	}
	allocator, cancelAllocator := remote.NewAllocator(context.Background(), version.WebSocketDebuggerURL)
	ctx, cancelBrowser := chromedp.NewContext(allocator)
	ctx, cancelTimeout := context.WithTimeout(ctx, 3*time.Hour)
	defer func() {
		if t.Failed() {
			writePageLayoutArtifacts(t, ctx)
		}
		cancelTimeout()
		cancelBrowser()
		cancelAllocator()
	}()
	if err := stubGravatarRequests(ctx); err != nil {
		t.Fatalf("stub external avatar requests: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
			return err
		}
		_, err := chromedp.Call(ctx, runtime.Enable, struct{}{})
		return err
	})); err != nil {
		t.Fatalf("enable browser instrumentation: %v", err)
	}
	shiftObserver := `new PerformanceObserver((items)=>{for(const item of items.getEntries()){if(!item.hadRecentInput){window.__pageLayoutCLS=(window.__pageLayoutCLS||0)+item.value;window.__pageLayoutCLSDetails=(window.__pageLayoutCLSDetails||[]).concat((item.sources||[]).map(source=>{const node=source.node;const tag=node&&typeof node.tagName==="string"?node.tagName.toLowerCase():"unknown";return (tag+(node&&node.className?"."+String(node.className).trim().replace(/\s+/g,"."):""))+" "+JSON.stringify({previous:source.previousRect,current:source.currentRect})}))}}}).observe({type:"layout-shift",buffered:true});`
	if _, err := chromedp.Call(ctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: shiftObserver}); err != nil {
		t.Fatalf("install layout shift observer: %v", err)
	}
	var lock sync.Mutex
	currentPage := ""
	documentStatus := 0
	var browserErrors []string
	requestURLs := make(map[network.RequestID]string)
	if err := chromedp.Listen(ctx, func(event any) {
		lock.Lock()
		defer lock.Unlock()
		switch value := event.(type) {
		case *runtime.EventExceptionThrown:
			details := value.ExceptionDetails
			message := details.Text
			if details.Exception != nil && details.Exception.Description != "" {
				message = details.Exception.Description
			}
			browserErrors = append(browserErrors, fmt.Sprintf("%s: %s at %s:%d:%d", currentPage, message, details.URL, details.LineNumber+1, details.ColumnNumber+1))
		case *runtime.EventConsoleAPICalled:
			if fmt.Sprint(value.Type) == "error" || fmt.Sprint(value.Type) == "warning" || fmt.Sprint(value.Type) == "warn" {
				browserErrors = append(browserErrors, currentPage+": console "+fmt.Sprint(value.Type))
			}
		case *network.EventLoadingFailed:
			browserErrors = append(browserErrors, currentPage+": request failed: "+requestURLs[value.RequestID]+" ("+value.ErrorText+")")
		case *network.EventRequestWillBeSent:
			requestURLs[value.RequestID] = value.Request.URL
		case *network.EventResponseReceived:
			if value.Type == network.ResourceTypeDocument {
				documentStatus = int(value.Response.Status)
			} else if value.Response.Status >= http.StatusBadRequest {
				browserErrors = append(browserErrors, fmt.Sprintf("%s: HTTP %d %s", currentPage, value.Response.Status, value.Response.URL))
			}
		}
	}); err != nil {
		t.Fatalf("listen for browser errors: %v", err)
	}
	viewports := []struct {
		width  int
		height int
	}{
		{320, 640}, {375, 812}, {390, 844},
		{639, 800}, {640, 800}, {767, 800}, {768, 1024},
		{820, 1180}, {1023, 800}, {1024, 768},
		{1279, 800}, {1280, 800}, {1440, 900}, {1920, 1080},
	}
	for _, scenario := range scenarios {
		scenarioViewports := viewports
		if scenario.stress {
			scenarioViewports = []struct {
				width  int
				height int
			}{{320, 640}, {768, 1024}, {1280, 800}}
		}
		for _, theme := range []string{"dark", "light"} {
			var themeBackground string
			for _, viewport := range scenarioViewports {
				name := fmt.Sprintf("%s/%s/%dx%d", scenario.path, theme, viewport.width, viewport.height)
				t.Run(name, func(t *testing.T) {
					t.Cleanup(func() {
						if t.Failed() {
							writePageLayoutArtifacts(t, ctx)
						}
					})
					lock.Lock()
					currentPage = name
					documentStatus = 0
					browserErrors = nil
					requestURLs = make(map[network.RequestID]string)
					lock.Unlock()
					if err := chromedp.Do(ctx,
						chromedp.EmulateViewport(int64(viewport.width), int64(viewport.height)),
						setPageLayoutCookies(scenario.client, theme),
						setLayoutBearer(scenario.bearer),
						chromedp.Navigate(baseURL(t)+scenario.path),
						chromedp.WaitReady("body"),
						chromedp.Sleep(100*time.Millisecond),
					); err != nil {
						t.Fatalf("load page: %v", err)
					}
					lock.Lock()
					status := documentStatus
					lock.Unlock()
					if status != scenario.status {
						t.Errorf("document status = %d, want %d", status, scenario.status)
					}
					if scenario.stress {
						const stressFixture = `(() => {
const main=document.querySelector("#main-content");
if(!main)return "main content is missing";
const onion="a".repeat(56)+".onion",token="t".repeat(64),name="n".repeat(64);
if(onion.length!==62||token.length!==64||name.length!==64)return "stress fixture value lengths are invalid";
const paragraph=document.createElement("p"),nameValue=document.createElement("span");
nameValue.className="long-string";nameValue.textContent=name;paragraph.append(nameValue,document.createTextNode(" — "+Array(8).fill("تُحفظ إعداداتك وتظهر بوضوح على كل الأجهزة التي تستخدمها.").join(" ")));
main.append(paragraph);
for(const value of [onion,token]){const block=document.createElement("div"),code=document.createElement("code");block.className="code-block";block.dir="ltr";code.className="code-content";code.tabIndex=0;code.setAttribute("aria-label","Long address or token");code.textContent=value;block.append(code);main.append(block)}
document.documentElement.style.fontSize="200%";
return "";
})()`
						var result string
						if err := chromedp.Do(ctx, capture(chromedp.Evaluate[string](stressFixture), &result), chromedp.Sleep(100*time.Millisecond)); err != nil {
							t.Fatalf("apply 200%% text zoom and stress content: %v", err)
						}
						if result != "" {
							t.Fatal(result)
						}
						var settled bool
						if err := chromedp.Do(ctx, chromedp.Sleep(100*time.Millisecond), capture(chromedp.Evaluate[bool](`new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>{window.__pageLayoutCLS=0;window.__pageLayoutCLSDetails=[];resolve(true)})))`, chromedp.EvalAwaitPromise), &settled)); err != nil {
							t.Fatalf("settle stress content before layout measurement: %v", err)
						}
					}
					var snapshot string
					if err := chromedp.Do(ctx, capture(chromedp.Evaluate[string](layoutSnapshotScript), &snapshot)); err != nil {
						t.Fatalf("inspect page layout: %v", err)
					}
					var report pageLayoutReport
					if err := json.Unmarshal([]byte(snapshot), &report); err != nil {
						t.Fatalf("decode layout inspection: %v", err)
					}
					if scenario.direction != "" && (report.Direction != scenario.direction || report.Language != "ar") {
						t.Errorf("Arabic page direction/language = %q/%q, want rtl/ar", report.Direction, report.Language)
					}
					var clsDetails []string
					if err := chromedp.Do(ctx, capture(chromedp.Evaluate[[]string](`window.__pageLayoutCLSDetails||[]`), &clsDetails)); err != nil {
						t.Fatalf("inspect layout shift sources: %v", err)
					}
					report.CLSDetails = clsDetails
					assertPageLayoutReport(t, report, viewport.width, scenario.gallery)
					if viewport.width == viewports[0].width && viewport.height == viewports[0].height {
						if theme == "dark" {
							themeBackground = report.Background
						} else if themeBackground == report.Background {
							t.Error("light and dark themes render the same background token")
						}
					}
					if viewport.width == viewports[0].width || viewport.width == 1280 {
						if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool]("(function(){"+axeCore+";return true})()")); err != nil {
							t.Fatalf("inject vendored axe-core: %v", err)
						}
						var axeResult string
						axeScript := `axe.run(document,{runOnly:{type:"tag",values:["wcag2a","wcag2aa","wcag21a","wcag21aa","wcag22aa"]}}).then(r=>JSON.stringify(r.violations.map(v=>({id:v.id,impact:v.impact,nodes:v.nodes.map(n=>n.target.join(" ")+": "+n.failureSummary)}))))`
						if err := chromedp.Do(ctx, capture(chromedp.Evaluate[string]("(async()=>await "+axeScript+")()", chromedp.EvalAwaitPromise), &axeResult)); err != nil {
							t.Fatalf("run axe-core: %v", err)
						}
						var violations []struct {
							ID     string   `json:"id"`
							Impact string   `json:"impact"`
							Nodes  []string `json:"nodes"`
						}
						if err := json.Unmarshal([]byte(axeResult), &violations); err != nil {
							t.Fatalf("decode axe-core violations: %v", err)
						}
						for _, violation := range violations {
							t.Errorf("axe %s (%s): %s", violation.ID, violation.Impact, strings.Join(violation.Nodes, "; "))
						}
					}
					lock.Lock()
					for _, browserError := range browserErrors {
						t.Error(browserError)
					}
					lock.Unlock()
				})
			}
		}
	}
}

func TestHomeHeroAlignmentAtEveryViewport(t *testing.T) {
	publicClient := &http.Client{Timeout: 15 * time.Second}
	user := testUser(t)
	runPageLayoutConformance(t, []pageLayoutScenario{
		{path: "/", client: publicClient, status: http.StatusOK},
		{path: "/", client: user.client, status: http.StatusOK},
	})
}

func TestPageLayoutStressContent(t *testing.T) {
	client := &http.Client{Timeout: 15 * time.Second}
	runPageLayoutConformance(t, []pageLayoutScenario{
		{path: "/server/about?lang=ar", client: client, status: http.StatusOK, direction: "rtl", stress: true},
	})
}

func setPageLayoutCookies(client *http.Client, theme string) chromedp.Action[chromedp.Void] {
	return chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		parsed, err := url.Parse(baseURLForBrowser())
		if err != nil {
			return err
		}
		if client != nil && client.Jar != nil {
			for _, cookie := range client.Jar.Cookies(parsed) {
				httpOnly := cookie.HttpOnly
				if _, err := chromedp.Call(ctx, network.SetCookie, network.SetCookieParams{Name: cookie.Name, Value: cookie.Value, URL: parsed.String(), HTTPOnly: &httpOnly}); err != nil {
					return err
				}
			}
		}
		_, err = chromedp.Call(ctx, network.SetCookie, network.SetCookieParams{Name: "theme", Value: theme, URL: parsed.String()})
		if err != nil {
			return err
		}
		consent := url.QueryEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1,"version":"1"}`)
		_, err = chromedp.Call(ctx, network.SetCookie, network.SetCookieParams{Name: "cookie_consent", Value: consent, URL: parsed.String()})
		return err
	})
}

func setLayoutBearer(token string) chromedp.Action[chromedp.Void] {
	return chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		headers := network.Headers{}
		if token == "" {
			_, err := chromedp.Call(ctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: headers})
			return err
		}
		headers["Authorization"] = "Bearer " + token
		_, err := chromedp.Call(ctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: headers})
		return err
	})
}

func baseURLForBrowser() string {
	return strings.TrimRight(os.Getenv("E2E_BASE_URL"), "/")
}

const layoutSnapshotScript = `(() => {
const visible=e=>{const r=e.getBoundingClientRect();if(e.closest('[aria-hidden="true"],[inert],details:not([open])'))return false;for(let n=e;n;n=n.parentElement){const s=getComputedStyle(n);if(s.display==="none"||s.visibility==="hidden"||Number(s.opacity)===0)return false}return r.width>0&&r.height>0};
const clipped=e=>{for(let p=e.parentElement;p;p=p.parentElement){const s=getComputedStyle(p);if(/(auto|scroll)/.test(s.overflowX)||/(auto|scroll)/.test(s.overflowY))return true}return false};
const describe=e=>"<"+e.tagName.toLowerCase()+(e.id?"#"+e.id:"")+(e.className&&typeof e.className==="string"?"."+e.className.trim().replace(/\s+/g,"."):"")+">";
const outside=[],unlabeled=[],emptySelect=[],rawText=[],iconNames=[],overlaps=[],zeroGaps=[],invalid=[],buttonGaps=[],custom=[],uncatalogued=[],hitAreas=[],heroAlignment=[],gallery=[],drawer=[];
document.documentElement.style.overflowX="visible";document.body.style.overflowX="visible";
const width=innerWidth, root=document.documentElement;
if(root.scrollWidth>width){
  outside.push("document scrollWidth "+root.scrollWidth+" > "+width);
  for(const entry of [...document.querySelectorAll("body *")].map(element=>({element,overflow:element.scrollWidth-element.clientWidth})).filter(entry=>entry.overflow>1).sort((a,b)=>b.overflow-a.overflow).slice(0,8)){
    const style=getComputedStyle(entry.element);
    outside.push(describe(entry.element)+" scroll overflow "+entry.overflow+"px; overflow-x="+style.overflowX);
  }
}
const elements=[...document.querySelectorAll("body *")].filter(visible);
for(const hero of document.querySelectorAll(".page-header--hero")){const title=hero.querySelector(".page-title"),lead=hero.querySelector(".page-lead"),action=hero.querySelector(".url-shortener-submit,.cluster,.btn-primary,button[type=submit],a.btn");const center=e=>{const r=e.getBoundingClientRect();return (r.left+r.right)/2};if(title&&lead&&action&&visible(title)&&visible(lead)&&visible(action)){for(const [name,element] of [["lead",lead],["main action",action]]){const delta=Math.abs(center(title)-center(element));if(delta>1)heroAlignment.push(describe(hero)+" "+name+" center differs from title by "+delta.toFixed(2)+"px")}}}
for(const e of elements){const r=e.getBoundingClientRect();if([...e.classList].some(name=>/^admin-style-\d+$/.test(name)))uncatalogued.push(describe(e)+" uses an unapproved dynamic admin class");if(!clipped(e)&&(r.left<-.5||r.right>width+.5))outside.push(describe(e)+" bounds "+r.left.toFixed(1)+".."+r.right.toFixed(1));
if(e.matches("select")&&!e.options.length)emptySelect.push(describe(e));
if(e.matches("input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=reset]),select,textarea")){if(!e.closest(".CodeMirror")&&!e.labels?.length&&!e.getAttribute("aria-label")&&!e.getAttribute("aria-labelledby"))unlabeled.push(describe(e))}
if(e.matches("button")&&!e.innerText.trim()&&!e.getAttribute("aria-label"))unlabeled.push(describe(e));
if(e.matches("[role=switch],[role=radio],[role=tab]")&&!e.getAttribute("aria-label")&&!e.innerText.trim())unlabeled.push(describe(e));
}
for(const control of elements.filter(e=>e.matches('input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=reset]),select,textarea')&&!e.closest('[data-gallery-state="invalid"],[data-gallery-state="error"]'))){if(control.matches(':user-invalid,[aria-invalid="true"]')||control.closest('.form-group')?.querySelector('.form-group-error'))invalid.push(describe(control)+' shows invalid styling on initial load')}
const space4Value=getComputedStyle(root).getPropertyValue('--space-4').trim(),space4Number=parseFloat(space4Value),space4=space4Value.endsWith('rem')?space4Number*parseFloat(getComputedStyle(root).fontSize):space4Number;
for(const form of document.querySelectorAll('form')){const controls=[...form.querySelectorAll('input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=reset]),select,textarea')].filter(visible);for(const button of form.querySelectorAll('button[type=submit],input[type=submit],.form-actions,.button-row')){const row=button.matches('.form-actions,.button-row')?button:(button.closest('.form-actions,.button-row')||button);if(!visible(row))continue;const br=row.getBoundingClientRect(),previous=controls.filter(control=>control.getBoundingClientRect().bottom<=br.top).sort((a,b)=>b.getBoundingClientRect().bottom-a.getBoundingClientRect().bottom)[0];if(!previous)continue;const gap=br.top-previous.getBoundingClientRect().bottom;if(gap+.5<space4)buttonGaps.push(describe(previous)+' to '+describe(row)+' is '+gap.toFixed(1)+'px; requires '+space4.toFixed(1)+'px')}}
const text=[...document.body.querySelectorAll("body *")].filter(visible).flatMap(e=>e.closest("code,pre,kbd,samp,script,style,[translate='no']")?[]:[...e.childNodes].filter(n=>n.nodeType===3).map(n=>n.textContent.trim())).filter(Boolean);
const keyShape=/^[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+$/;
const invalidText=s=>keyShape.test(s)||/(undefined|null|NaN|\[object|\{\{)/.test(s);
for(const s of text)if(invalidText(s))rawText.push(s.slice(0,120));
for(const e of document.querySelectorAll("[aria-label],[title]"))if(!e.closest("[translate='no']"))for(const attribute of ["aria-label","title"]){const value=e.getAttribute(attribute)?.trim();if(value&&invalidText(value))rawText.push(describe(e)+" "+attribute+"="+value.slice(0,120))}
for(const e of document.querySelectorAll("a,button,summary,[role=button],[role=link],[role=menuitem],[role=option],[role=radio],[role=switch],[role=tab]")){if(!visible(e)||e.innerText.trim())continue;if(!e.getAttribute("aria-label")?.trim()||!e.getAttribute("title")?.trim())iconNames.push(describe(e)+" requires non-empty aria-label and title")}
const candidates=elements.filter(e=>e.matches("a,button,input,select,textarea,[role=button],[role=link],[role=checkbox],[role=combobox],[role=menuitem],[role=option],[role=radio],[role=switch],[role=tab],[role=treeitem],p,h1,h2,h3,h4,li,td,th,label")&&!(e.matches("textarea")&&e.closest(".CodeMirror"))&&(e.matches("a,button,input,select,textarea,[role=button],[role=link],[role=checkbox],[role=combobox],[role=menuitem],[role=option],[role=radio],[role=switch],[role=tab],[role=treeitem]")||[...e.childNodes].some(n=>n.nodeType===3&&n.textContent.trim())));
for(let i=0;i<candidates.length;i++)for(let j=i+1;j<candidates.length;j++){const a=candidates[i],b=candidates[j];if(a.contains(b)||b.contains(a)||a.closest(".nav-panel,.sidebar,.nav-overlay,.cookie-banner,.site-banner,.skip-link,dialog[open],[popover]:popover-open,.toast-container,.toast")||b.closest(".nav-panel,.sidebar,.nav-overlay,.cookie-banner,.site-banner,.skip-link,dialog[open],[popover]:popover-open,.toast-container,.toast"))continue;const x=a.getBoundingClientRect(),y=b.getBoundingClientRect();if(Math.min(x.right,y.right)-Math.max(x.left,y.left)>1&&Math.min(x.bottom,y.bottom)-Math.max(x.top,y.top)>1)overlaps.push(describe(a)+" "+JSON.stringify({left:x.left,top:x.top,right:x.right,bottom:x.bottom})+" overlaps "+describe(b)+" "+JSON.stringify({left:y.left,top:y.top,right:y.right,bottom:y.bottom}))}
for(const parent of elements){const children=[...parent.children],ps=getComputedStyle(parent),rowGap=parseFloat(ps.rowGap)||0,columnGap=parseFloat(ps.columnGap)||0;for(let i=0;i<children.length-1;i++){const a=children[i],b=children[i+1];if(!visible(a)||!visible(b)||!a.matches(".section-card,.card,section,.button-row,.form-actions"))continue;const ar=a.getBoundingClientRect(),br=b.getBoundingClientRect(),as=getComputedStyle(a),bs=getComputedStyle(b),horizontal=Math.abs((ar.top+ar.bottom-br.top-br.bottom)/2)<Math.min(ar.height,br.height)/2,before=horizontal?ar.left<br.left:ar.top<br.top,distance=horizontal?(before?br.left-ar.right:ar.left-br.right):(before?br.top-ar.bottom:ar.top-br.bottom),margin=horizontal?(before?parseFloat(as.marginRight||0)+parseFloat(bs.marginLeft||0):parseFloat(bs.marginRight||0)+parseFloat(as.marginLeft||0)):(before?parseFloat(as.marginBottom||0)+parseFloat(bs.marginTop||0):parseFloat(bs.marginBottom||0)+parseFloat(as.marginTop||0)),gap=ps.display==="grid"?(horizontal?columnGap:rowGap):ps.display==="flex"?((ps.flexDirection.startsWith("row"))===horizontal?(horizontal?columnGap:rowGap):0):0;if(distance+margin+gap<=0)zeroGaps.push(describe(parent)+" has "+describe(a)+" touching "+describe(b))}}
for(const e of elements.filter(e=>e.matches(".toggle-track,.tile,.tile-option,.segmented-option"))){const r=e.getBoundingClientRect(),p=e.closest(".toggle,.tile-picker,.segmented-control,[role=switch],[role=radio],[role=tab]");if(r.width<=0||r.height<=0)custom.push(describe(e)+" has no rendered size");if(!p)custom.push(describe(e)+" has no custom-control container");else{const c=p.getBoundingClientRect();if(r.left<c.left-.5||r.right>c.right+.5||r.top<c.top-.5||r.bottom>c.bottom+.5)custom.push(describe(e)+" extends outside "+describe(p));const label=p.querySelector(".toggle-label,.tile-label,.segmented-label,label");if(label&&!e.matches(".tile")){const l=label.getBoundingClientRect();if(Math.min(r.right,l.right)-Math.max(r.left,l.left)>1&&Math.min(r.bottom,l.bottom)-Math.max(r.top,l.top)>1)custom.push(describe(e)+" overlaps its label")}}}
for(const e of elements.filter(e=>e.matches("a,button,input:not(.visually-hidden):not(.sr-only):not(.nav-checkbox),select,textarea,[role=button],[role=link],[role=checkbox],[role=combobox],[role=menuitem],[role=option],[role=radio],[role=switch],[role=tab],[role=treeitem]")&&!e.closest(".CodeMirror"))){const r=e.getBoundingClientRect(),sm=/\b(sm|btn-sm|size-sm)\b/.test(String(e.className)),min=width<768?44:sm?24:44;if(r.width+0.5<min||r.height+0.5<min)hitAreas.push(describe(e)+" is "+r.width.toFixed(1)+"x"+r.height.toFixed(1)+"; requires "+min+"px")}
for(const checkbox of document.querySelectorAll("input.nav-checkbox")){const associated=[...document.querySelectorAll('label[for="'+checkbox.id+'"]')].filter(label=>label.matches(".nav-toggle,.nav-toggle-label"));if(!associated.length)hitAreas.push(describe(checkbox)+" has no associated navigation label");for(const label of associated.filter(visible)){const r=label.getBoundingClientRect();if(r.width+0.5<44||r.height+0.5<44)hitAreas.push(describe(label)+" is "+r.width.toFixed(1)+"x"+r.height.toFixed(1)+"; requires 44px")}}
const toggle=document.querySelector("#nav-toggle,#admin-nav-toggle"),nav=document.querySelector("#primary-navigation,#admin-navigation");if(toggle&&nav&&width<768){toggle.checked=true;toggle.dispatchEvent(new Event("change",{bubbles:true}));const r=nav.getBoundingClientRect();if(Math.abs(r.height-innerHeight)>2)drawer.push("drawer height "+r.height.toFixed(1)+" != viewport "+innerHeight);for(const group of nav.querySelectorAll("details:not([open])")){group.querySelector("summary")?.click()}for(const a of nav.querySelectorAll("a")){if(!visible(a))drawer.push("drawer link hidden: "+a.href)}}
if(document.documentElement.dataset.theme!=="dark"&&document.documentElement.dataset.theme!=="light")drawer.push("unexpected theme "+document.documentElement.dataset.theme);
if(location.pathname==="/debug/components"){
for(const theme of ["dark","light"])for(const dir of ["ltr","rtl"]){if(!document.querySelector('[data-theme="'+theme+'"][dir="'+dir+'"]'))gallery.push("gallery has no "+theme+"/"+dir+" variation")}
for(const size of ["sm","md","lg","xl"]){const matches=[...document.querySelectorAll('[data-gallery-size="'+size+'"]')].filter(e=>e.matches(".btn,.input,select,textarea,.tile,.toggle-track,.icon"));if(!matches.length)gallery.push("gallery has no "+size+" component size");const icon=matches.some(e=>e.matches(".icon"));let expected=parseFloat(getComputedStyle(root).getPropertyValue("--"+(icon?"icon-":"size-")+size))*16;if(size==="sm"&&width<768&&!icon)expected=parseFloat(getComputedStyle(root).getPropertyValue("--size-md"))*16;for(const e of matches){const r=e.getBoundingClientRect();if(r.width<=0||r.height+1.5<expected)gallery.push(size+" gallery component height "+r.height.toFixed(1)+"px; expected at least "+expected+"px")}}
const matrix={button:["default","hover","active","focus-visible","disabled","loading"],link:["default","hover","focus-visible","current"],input:["default","hover","focus","invalid","disabled","read-only"],select:["default","hover","focus","invalid","disabled","read-only"],textarea:["default","hover","focus","invalid","disabled","read-only"],toggle:["off","on","focus","off-disabled","on-disabled"],checkbox:["off","on","focus","off-disabled","on-disabled","indeterminate"],radio:["off","on","focus","off-disabled","on-disabled"],tile:["default","hover","selected","focus","disabled"],badge:["ok","warning","error","info","neutral"],status:["ok","warning","error","info","neutral"],alert:["info","success","warning","error"],toast:["info","success","warning","error"],table:["empty","one-row","many-rows","sorted"],modal:["open","closing","focus-trapped","backdrop"],popover:["open","closing","focus-trapped","backdrop"],"hub-entry":["default","hover","focus-visible"]};
for(const item of document.querySelectorAll('[data-component="table"][data-state]')){const expected={empty:0,"one-row":1,"many-rows":25}[item.dataset.state];if(expected!==undefined&&item.querySelectorAll("tbody tr").length!==expected)gallery.push("table/"+item.dataset.state+" has "+item.querySelectorAll("tbody tr").length+" rows; expected "+expected)}
const catalog=["button","link","input","select","textarea","form-group","toggle","checkbox","radio","tile","badge","alert","toast","modal","popover","table","navigation","header-footer","hub-entry","hub-list","info-list","empty-state","site-banner","icon","status","cookie-banner","code-copy","stats-list","admin-shell","theme-toggle","skip-link"];
const sized={button:["sm","lg","xl"],input:["sm","lg"],select:["sm","lg"],textarea:["sm","lg"],toggle:["sm","lg"],tile:["sm","lg","xl"],badge:["sm","lg"],table:["sm"],"empty-state":["lg","xl"]};
for(const theme of ["dark","light"])for(const dir of ["ltr","rtl"]){const variation=document.querySelector('[data-theme="'+theme+'"][dir="'+dir+'"]');if(variation){for(const component of catalog)if(!variation.querySelector('[data-component="'+component+'"][data-state]'))gallery.push(theme+"/"+dir+" catalog component missing: "+component);for(const [component,states] of Object.entries(matrix))for(const state of states){const item=variation.querySelector('[data-component="'+component+'"][data-state="'+state+'"]');if(!item){gallery.push(theme+"/"+dir+" component state missing: "+component+"/"+state);continue}const example=item.querySelector('[data-gallery-state="'+state+'"]');const controlSelector="button,a,input,select,textarea,dialog,[popover],[role=checkbox],[role=switch],[role=radio],.badge,.status,.alert,.toast,.data-table";const control=example&&(example.matches(controlSelector)?example:example.querySelector(controlSelector));if(!control||!example)gallery.push(theme+"/"+dir+" component has no targetable control: "+component+"/"+state);for(const size of sized[component]||[])if(!item.querySelector('[data-gallery-size="'+size+'"]'))gallery.push(theme+"/"+dir+" component state size missing: "+component+"/"+state+"/"+size);if(state==="disabled"||state==="off-disabled"||state==="on-disabled"){if(control&&!control.matches(":disabled")&&!control.querySelector(":disabled"))gallery.push(component+"/"+state+" has no disabled control")}if(state==="invalid"&&control&&(!control.matches('[aria-invalid="true"]')||!example.querySelector(".form-group-error")))gallery.push(component+"/invalid lacks an invalid control or message");if(state==="read-only"&&control&&!control.matches(':read-only,[aria-readonly="true"]'))gallery.push(component+"/read-only lacks a read-only control");if((state==="focus"||state==="focus-visible")&&control&&!control.matches("[autofocus]"))gallery.push(component+"/"+state+" has no focusable state control");if(component==="button"&&state==="active"&&control&&!control.matches('[aria-pressed="true"]'))gallery.push("button/active lacks pressed state");if(state==="loading"&&control&&(!control.matches('[aria-busy="true"]')||!control.querySelector(".spinner")))gallery.push("button/loading lacks its busy state or spinner");if(state==="selected"&&control&&(!control.matches('[aria-checked="true"]')||!control.querySelector(".tile-check")))gallery.push("tile/selected lacks checked state or check mark");if(component==="table"&&state==="empty"&&example.querySelectorAll("tbody tr").length)gallery.push("table/empty contains rows");if(component==="table"&&state==="sorted"&&!example.querySelector('[aria-sort]'))gallery.push("table/sorted has no sorted header");if(component==="checkbox"&&state==="indeterminate"&&control&&!control.matches('[aria-checked="mixed"]'))gallery.push("checkbox/indeterminate lacks mixed semantics");if(component==="popover"&&state==="open"){const popover=example.querySelector("[popover]");if(!popover||!popover.matches(":popover-open"))gallery.push("popover/open is not displayed")}if(component==="popover"&&state==="closing"){const popover=example.querySelector("[popover]");if(popover&&popover.showPopover){popover.showPopover();popover.hidePopover();if(popover.matches(":popover-open"))gallery.push("popover/closing did not close")}}if(component==="modal"&&state==="focus-trapped"){const dialog=example.querySelector("dialog");if(dialog&&dialog.showModal){if(dialog.open)dialog.close();dialog.showModal();if(!dialog.matches(":modal"))gallery.push("modal/focus-trapped is not modal");dialog.close()}}if(component==="modal"&&state==="closing"){const dialog=example.querySelector("dialog");if(dialog&&dialog.open){dialog.close();if(dialog.open)gallery.push("modal/closing did not close")}}}}}
for(const theme of ["dark","light"])for(const dir of ["ltr","rtl"]){const variation=document.querySelector('[data-theme="'+theme+'"][dir="'+dir+'"]');const modal=variation.querySelector('[data-component="modal"][data-state="backdrop"] dialog');if(modal&&modal.showModal){if(modal.open)modal.close();modal.showModal();if(!modal.matches(":modal")||!modal.hasAttribute("aria-modal"))gallery.push(theme+"/"+dir+" modal/backdrop is not modal");modal.close()}const popover=variation.querySelector('[data-component="popover"][data-state="backdrop"] [popover]');if(popover&&popover.showPopover){popover.showPopover();if(!popover.matches(":popover-open"))gallery.push(theme+"/"+dir+" popover/backdrop is not open");popover.hidePopover()}}
}
return JSON.stringify({language:root.lang||'en',direction:root.dir||'ltr',timezone:root.getAttribute('data-timezone')||'',dateFormat:root.getAttribute('data-date-format')||'auto',timeFormat:root.getAttribute('data-time-format')||'auto',theme:root.dataset.theme,background:getComputedStyle(root).getPropertyValue("--color-bg").trim(),width,scrollWidth:root.scrollWidth,outside,unlabeled,emptySelect,rawText,iconNames,overlaps,zeroGaps,invalid,buttonGaps,timestamps:[...document.querySelectorAll('time[datetime]')].filter(visible).map(time=>({text:time.textContent.trim(),datetime:time.getAttribute('datetime')})),custom,uncatalogued,hitAreas,heroAlignment,drawer,gallery,cls:window.__pageLayoutCLS||0});
})()`

func assertPageLayoutReport(t *testing.T, report pageLayoutReport, width int, gallery bool) {
	t.Helper()
	for _, finding := range [][]string{report.Outside, report.Unlabeled, report.EmptySelect, report.RawText, report.IconNames, report.Overlaps, report.ZeroGaps, report.Invalid, report.ButtonGaps, report.Custom, report.Uncatalogued, report.HitAreas, report.HeroAlignment, report.Drawer} {
		for _, detail := range finding {
			t.Error(detail)
		}
	}
	if report.Width != width || report.ScrollWidth > report.Width {
		t.Errorf("document width is %d/%d; expected viewport width %d without overflow", report.ScrollWidth, report.Width, width)
	}
	if report.CLS >= 0.1 {
		t.Errorf("layout shift score %.4f is not below 0.1: %s", report.CLS, strings.Join(report.CLSDetails, "; "))
	}
	for _, timestamp := range report.Timestamps {
		parsed, err := time.Parse(time.RFC3339, timestamp.Datetime)
		if err != nil {
			t.Errorf("visible timestamp %q has invalid datetime %q: %v", timestamp.Text, timestamp.Datetime, err)
			continue
		}
		zone := commonformat.ServerLocation()
		if report.Timezone != "" {
			if location, err := time.LoadLocation(report.Timezone); err == nil {
				zone = location
			} else {
				t.Errorf("visible timestamp page has invalid timezone %q: %v", report.Timezone, err)
				continue
			}
		}
		want := commonformat.FormatTimeWithPreferences(parsed, report.Language, zone, report.DateFormat, report.TimeFormat)
		if timestamp.Text != want {
			t.Errorf("visible timestamp %q does not match locale %q datetime layout; want %q", timestamp.Text, report.Language, want)
		}
	}
	if gallery {
		for _, detail := range report.Gallery {
			t.Error(detail)
		}
	}
}

func writePageLayoutArtifacts(t *testing.T, ctx context.Context) {
	t.Helper()
	artifactDir := os.Getenv("E2E_ARTIFACT_DIR")
	if artifactDir == "" {
		return
	}
	if err := os.MkdirAll(artifactDir, 0700); err != nil {
		return
	}
	name := strings.NewReplacer("/", "_", " ", "_").Replace(t.Name())
	if screenshot, err := chromedp.Run(ctx, chromedp.CaptureScreenshot()); err == nil {
		_ = os.WriteFile(filepath.Join(artifactDir, name+".png"), screenshot, 0600)
	}
	if source, err := chromedp.Run(ctx, chromedp.OuterHTML("html")); err == nil {
		_ = os.WriteFile(filepath.Join(artifactDir, name+".html"), []byte(source), 0600)
	}
}
