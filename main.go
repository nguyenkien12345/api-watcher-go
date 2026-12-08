package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/elazarl/goproxy"
	"github.com/gen2brain/beeep"
)

type Config struct {
	Addr              string        // Cờ CLI: -addr 			=> Giá trị mặc định: 127.0.0.1:8888 	=> Ý nghĩa: Địa chỉ proxy lắng nghe. Bạn cấu hình trình duyệt dùng proxy tại địa chỉ này
	RulesPath         string        // Cờ CLI: -rules 			=> Giá trị mặc định: rules.json 		=> Ý nghĩa: File khai báo những API cần theo dõi
	InlineRules       string        // Cờ CLI: -watch 			=> Giá trị mặc định: "" 				=> Ý nghĩa: Khai báo rule thẳng trên dòng lệnh, không cần file
	OutputDir         string        // Cờ CLI: -out-dir 		=> Giá trị mặc định: ./output 			=> Ý nghĩa: Thư mục lưu file JSON nếu rule không chỉ định đường dẫn
	CAFile            string        // Cờ CLI: -ca-file 		=> Giá trị mặc định: ca.crt 			=> Ý nghĩa: Chứng chỉ để proxy giải mã được HTTPS. Phải import vào máy thì mới đọc được nội dung các trang https
	IgnoreKeys        []string      // Cờ CLI: -ignore-keys 	=> Giá trị mặc định: rỗng 				=> Ý nghĩa: Các key luôn thay đổi (timestamp, requestId...) cần bỏ qua khi so sánh, nếu không thì lần nào cũng báo diff
	MaxBodyBytes      int64         // Cờ CLI: -max-body-mb 	=> Giá trị mặc định: 10 MB 				=> Ý nghĩa: Response lớn hơn mức này thì bỏ qua để không tốn RAM
	ToastCooldown     time.Duration // Cờ CLI: -toast-cooldown 	=> Giá trị mặc định: 3s 				=> Ý nghĩa: Một API thì tối đa 3 giây mới hiện thông báo một lần, chống spam
	StripCacheHeaders bool          // Cờ CLI: -strip-cache 	=> Giá trị mặc định: true 				=> Ý nghĩa: Xoá header cache khỏi request để server luôn trả dữ liệu thật, không trả 304 Not Modified rỗng
}

type Rule struct {
	Pattern    string          // chuỗi để so khớp URL, ví dụ "/api/orders"
	OutputPath string          // file lưu bản gốc
	Methods    map[string]bool // các HTTP method được theo dõi
	IgnoreKeys map[string]bool // các key JSON bỏ qua khi so sánh
}

type RuleConfigJSON struct {
	Output     string   `json:"output"`
	Methods    []string `json:"methods"`
	IgnoreKeys []string `json:"ignore_keys"`
}

type Watcher struct {
	cfg Config

	// - rulesMu là khoá bảo vệ 2 field rules và rulesModTime
	rulesMu      sync.RWMutex
	rules        []Rule
	rulesModTime time.Time

	fileLocks sync.Map

	// - toastMu là khoá bảo vệ field lastToasted
	toastMu sync.Mutex

	// - Mỗi lần muốn khởi tạo giá trị của thằng lastToasted thì bắt buộc phải dùng make. make là bước tạo ra cái map thật để ghi vào được
	// - notifyAsync ghi vào map này mỗi khi bắn thông báo: w.lastToasted[key] = time.Now() // ghi vào map
	lastToasted map[string]time.Time
}

// + w := &Watcher{...}: tạo struct và lấy con trỏ luôn
// + Watcher{...} tạo Watcher, & lấy địa chỉ → w có kiểu *Watcher
func NewWatcher(cfg Config) (*Watcher, error) {
	w := &Watcher{
		// Các field rulesMu, rules, rulesModTime, fileLocks,... không cần điền vì zero value của chúng dùng được ngay
		// Riêng lastToasted bắt buộc phải make(...), nếu không nó là map nil và ghi vào sẽ panic
		cfg:         cfg,
		lastToasted: make(map[string]time.Time),
	}

	// Phần trước dấu ; chạy trước và tạo biến err. Phần sau dấu ; là điều kiện. Biến err chỉ tồn tại trong khối if này, ra ngoài khối if này là mất
	if err := w.reloadRulesIfNeeded(true); err != nil {
		// Lỗi: trả nil cho *Watcher kèm lỗi
		return nil, err
	}

	// Thành công: trả w kèm nil cho error
	return w, nil
}

// + Hàm reloadRulesIfNeeded tự động nạp lại rules.json nếu file có thay đổi (Hot-Reload) và kết hợp với các rule truyền động qua tham số dòng lệnh (-watch)
// - force = true: gọi lúc khởi động trong NewWatcher → ép nạp bằng được
// - force = false: gọi trong matchRules mỗi khi có request tới → chỉ nạp lại khi file rules.json mới được sửa
func (w *Watcher) reloadRulesIfNeeded(force bool) error {
	// - fileModTime: lưu thời điểm chỉnh sửa gần nhất của file rules.json (dùng để kiểm tra file có đổi không và lưu lại vào w.rulesModTime)
	var fileModTime time.Time
	// - fileRules: lưu danh sách rule đọc được từ file rules.json (trước khi gộp với -watch)
	var fileRules []Rule

	// - w.cfg.RulesPath là đường dẫn tới file cấu hình rules (mặc định là "rules.json", hoặc giá trị user truyền qua cờ -rules). Nếu để rỗng "" thì bỏ qua bước đọc file
	if w.cfg.RulesPath != "" {
		// - os.Stat: chỉ hỏi hệ điều hành thông tin file (tồn tại không, sửa lúc nào) — chưa đọc nội dung file
		info, err := os.Stat(w.cfg.RulesPath)
		if err != nil {
			// - Lỗi không phải không tồn tại (vd mất quyền đọc), hoặc file không tồn tại mà user cũng không truyền -watch (InlineRules == "")
			if !os.IsNotExist(err) || w.cfg.InlineRules == "" {
				return fmt.Errorf("không thể đọc file cấu hình %q: %w", w.cfg.RulesPath, err)
			}

			// - Nếu file rules.json không tồn tại nhưng user có truyền -watch → bỏ qua file, xuống phần dùng -watch
		} else {
			// - Khi file tồn tại (else)
			// - info: thông tin metadata của file rules.json vừa lấy từ os.Stat(...)
			// - .ModTime() (Modification Time): lấy mốc thời gian chỉnh sửa/lưu gần nhất của file đó (vd 2026-12-06 00:05:12 +0700)
			// => Dòng này lưu mốc thời gian đó vào fileModTime để đem so với lần nạp trước (w.rulesModTime), kiểm tra xem bạn có vừa sửa và lưu (Ctrl+S) file rules.json hay không
			fileModTime = info.ModTime()

			// - w.rulesMu là ổ khóa dùng chung cho cả cặp w.rules và w.rulesModTime:
			// - Hình dung: w.rules và w.rulesModTime là 2 món đồ trong cùng 1 cái tủ, còn w.rulesMu là ổ khóa của cái tủ. Muốn lấy đồ ra xem thì bạn khóa/mở ổ khóa tủ (w.rulesMu), chứ không vặn khóa trực tiếp lên món đồ (w.rulesModTime)

			// - Chỉ giữ khóa đúng 1 dòng đọc w.rulesModTime (không giữ khóa trong lúc đọc file/parse JSON)
			// - Cực kỳ quan trọng: phía dưới hàm sẽ gọi w.rulesMu.Lock() (khóa ghi). Nếu dùng defer w.rulesMu.RUnlock(), chính goroutine này vẫn đang ôm RLock mà đi xin Lock() → deadlock (treo vĩnh viễn)!
			w.rulesMu.RLock()

			// - fileModTime.After(w.rulesModTime): Kiểm tra thời điểm sửa file có mới hơn lần nạp gần nhất không
			// - Nếu force == false và file chưa đổi
			unchanged := !force && !fileModTime.After(w.rulesModTime)
			w.rulesMu.RUnlock()

			if unchanged {
				return nil
			}

			// - Đọc toàn bộ nội dung file rules.json vào raw ([]byte)
			raw, err := os.ReadFile(w.cfg.RulesPath)
			if err != nil {
				return fmt.Errorf("lỗi đọc %q: %w", w.cfg.RulesPath, err)
			}

			// - Giải mã JSON raw thành []Rule (parsed)
			parsed, err := parseRulesJSON(raw, w.cfg)
			if err != nil {
				return fmt.Errorf("lỗi cú pháp trong %q: %w", w.cfg.RulesPath, err)
			}

			// - Lưu danh sách rule vừa parse ra biến ngoài if để đem xuống gộp với -watch
			fileRules = parsed
		}
	}

	// - Gộp fileRules + inlineRules (CLI ưu tiên ghi đè file, sắp xếp theo độ dài pattern giảm dần)
	inlineRules := parseInlineRules(w.cfg.InlineRules, w.cfg)
	merged := mergeRules(fileRules, inlineRules)
	// - Nếu gộp xong vẫn 0 rule (vd rules.json là {} và không có -watch)
	if len(merged) == 0 {
		return errors.New("không có rule hợp lệ nào được cấu hình (kiểm tra rules.json hoặc cờ -watch)")
	}

	// - Mọi việc nặng (đọc đĩa, parse JSON, sort) đều làm xong ở ngoài khóa; vào trong Lock() chỉ làm đúng 2 phép gán con trỏ cực nhanh. Đảm bảo khi hàng chục request đang RLock() đọc w.rules trong matchRules, không ai bị đọc dính dữ liệu đang ghi dở
	w.rulesMu.Lock()
	w.rules = merged
	w.rulesModTime = fileModTime
	w.rulesMu.Unlock()

	if !force {
		log.Printf("🔄 Đã tự động cập nhật lại cấu hình (%d API rules)", len(merged))
	}

	return nil
}

// + Hàm matchRules nhận một request, trả về danh sách các Rule khớp với request hiện tại
func (w *Watcher) matchRules(req *http.Request) []Rule {
	if req == nil || req.URL == nil {
		return nil
	}

	// - Tham số false trong reloadRulesIfNeeded có nghĩa là "chỉ nạp lại nếu file đã đổi"
	if err := w.reloadRulesIfNeeded(false); err != nil {
		log.Printf("⚠️ Cảnh báo reload rules: %v (giữ nguyên cấu hình cũ)", err)
	}

	// - req.URL là một struct đã tách sẵn (scheme, host, path...). .String() ghép lại thành chuỗi đầy đủ, ví dụ https://shop.com/api/users?page=1
	fullURL := req.URL.String()
	method := strings.ToUpper(req.Method)

	// - RLock() là khoá đọc (nhiều goroutine cùng đọc được, nhưng chặn người ghi). Cần khoá vì reloadRulesIfNeeded ở goroutine khác có thể đang thay cả danh sách rules đúng lúc ta duyệt
	// - Quên nhả khoá một lần là mọi request sau bị treo mãi. Đặt defer ngay sau Lock thì không thể quên. So với JS thì nó giống finally, nhưng viết ngay cạnh chỗ khoá thay vì dồn xuống cuối
	// - Quy tắc: Lock() xong thì dòng kế tiếp là defer Unlock(). defer nghĩa là: "chạy dòng này khi hàm kết thúc", bất kể kết thúc bằng cách nào
	w.rulesMu.RLock()
	defer w.rulesMu.RUnlock()

	// + Tại sao lại phải khai báo 2 dòng w.rulesMu.RLock() và defer w.rulesMu.RUnlock() vào trong hàm matchRules này nhỉ ?
	// => Trong hàm này, dữ liệu dùng chung là w.rules. Vậy liệu có ai đang ghi vào nó => Chính là hàm reloadRulesIfNeeded
	// - Hàm này chạy khi rules.json bị sửa, và nó chạy trong goroutine của một request nào đó, cùng lúc với các request khác đang duyệt w.rules. Tức là:
	// => Không khoá thì A có thể đọc phải dữ liệu đang bị thay (Go gọi là data race), kết quả sai hoặc crash khó đoán. Có RLock thì B (cần Lock) phải chờ A đọc xong mới được thay
	// => Quy tắc nhận biết nhanh: khoá khi đụng vào field của w (Watcher) (dữ liệu chia sẻ), không cần khoá với biến cục bộ

	var matched []Rule

	// - Go chỉ có for, không có while/forEach.
	// - range trả về 2 giá trị: chỉ số và phần tử. Ở đây không cần chỉ số nên dùng _ bỏ qua. Tương đương for (const r of rules) trong JS
	for _, r := range w.rules {
		// VD: Pattern /api/users sẽ khớp cả /api/users/5 và /v2/api/users-old
		if !strings.Contains(fullURL, r.Pattern) {
			continue
		}

		// Rule này có giới hạn method, mà method của request không nằm trong danh sách → bỏ qua rule
		if len(r.Methods) > 0 && !r.Methods[method] {
			continue
		}

		// Lưu ý phải gán lại: matched = append(matched, r), vì append có thể trả về một slice mới. Viết append(matched, r) mà không gán là kết quả bị vứt đi.
		matched = append(matched, r)
	}

	return matched
}

// + Hàm HandleRequest chuẩn hóa header của các request nằm trong diện theo dõi nhằm tránh việc server trả về định dạng nén lạ (Brotli/Zstd) hoặc 304 Not Modified
// + Hàm này là "callback" do goproxy gọi. Chúng ta sẽ không tự gọi hàm này
// + Mỗi request đi qua proxy, thư viện sẽ gọi HandleRequest. Vì vậy chữ ký hàm phải khớp đúng thứ thư viện yêu cầu (tham số và kiểu trả về)
// + Hàm này trả về 2 giá trị: *http.Request, *http.Response. Dấu * ở cả hai tham số chứng tỏ cả hai đều là con trỏ: bạn nhận đúng bản gốc, không phải bản copy
// + Thư viện quy định hàm xử lý phải nhận đúng 2 tham số đầu vào req *http.Request, _ *goproxy.ProxyCtx theo đúng kiểu. Thiếu một cái là lỗi compile, vì goproxy không nhận hàm có chữ ký khác nên cách đúng là giữ chỗ đó và đặt tên _ để nói: "biết có, cố tình không dùng"
// - req *http.Request: Lá thư trình duyệt gửi đi: method, URL, header, body
// - _ *goproxy.ProxyCtx: Cuốn sổ ghi chú của proxy cho lượt này (kèm request gốc, response, dữ liệu tạm...)
func (w *Watcher) HandleRequest(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
	// Trả về							Ý nghĩa
	// return req, nil					Cho request (đã sửa hoặc không) đi tiếp tới server
	// return nil, resp					Chặn lại, trả luôn resp giả về trình duyệt, không gọi server

	// - Hàm HandleRequest chỉ muốn sửa chứ không chặn, nên luôn return req, nil. Giống next() trong middleware Express

	if !isTrackableMethod(req.Method) {
		return req, nil
	}

	matched := w.matchRules(req)
	if len(matched) == 0 {
		return req, nil
	}

	// - Chỉ chấp nhận gzip/deflate để đảm bảo luôn giải nén được nội dung
	// - req là con trỏ, nên sửa req.Header là sửa thẳng request gốc đang đi qua proxy, không phải bản copy
	// - Trình duyệt thường báo "tôi nhận được gzip, br, zstd". Server hay chọn Brotli (br) hoặc Zstd, mà code extractResponseBody chỉ giải nén được gzip và deflate.
	// Ghi đè header này ép server chỉ dùng hai loại đó, nên body luôn đọc được
	req.Header.Set("Accept-Encoding", "gzip, deflate")

	// - Trình duyệt gửi kèm "tôi có bản cache rồi, nếu chưa đổi thì đừng gửi lại". Server sẽ trả 304 với body rỗng, proxy không có gì để so sánh. Xoá hai header này buộc server trả dữ liệu đầy đủ mỗi lần. Chỉ làm khi StripCacheHeaders bật (cờ -strip-cache, mặc định true)
	if w.cfg.StripCacheHeaders {
		req.Header.Del("If-None-Match")
		req.Header.Del("If-Modified-Since")
	}

	return req, nil
}

// + Hàm HandleResponse xử lý kết quả trả về từ server, chuẩn hóa dữ liệu và kiểm tra Diff
func (w *Watcher) HandleResponse(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
	if !shouldInspectResponse(resp, ctx) {
		return resp
	}

	matched := w.matchRules(ctx.Req)
	if len(matched) == 0 {
		return resp
	}

	// Chỉ đọc và giải nén body đúng 1 lần duy nhất cho dù khớp nhiều rule
	bodyBytes, err := extractResponseBody(resp, w.cfg.MaxBodyBytes)
	if err != nil {
		log.Printf("⚠️ Bỏ qua response [%s] do lỗi đọc body: %v", ctx.Req.URL.String(), err)
		return resp
	}
	if len(bytes.TrimSpace(bodyBytes)) == 0 {
		return resp
	}

	for _, rule := range matched {
		if err := w.processRuleMatch(rule, bodyBytes); err != nil {
			log.Printf("❌ Lỗi xử lý rule [%s]: %v", rule.Pattern, err)
		}
	}
	return resp
}

// + Hàm processRuleMatch xử lý một response đã khớp rule: chuẩn hoá dữ liệu, lưu bản gốc (nếu là lần đầu) hoặc so sánh với bản gốc để xuất file diff và bắn thông báo
// - w *Watcher: receiver con trỏ để dùng chung kho khóa fileLocks và cơ chế cooldown của notifyAsync
// - rule: rule vừa khớp (chứa Pattern, OutputPath, IgnoreKeys)
// - rawBody: dữ liệu response gốc (đã giải nén gzip/deflate từ HandleResponse)
// - Trả về: error nếu đọc/ghi file thất bại, hoặc nil nếu xử lý xong
func (w *Watcher) processRuleMatch(rule Rule, rawBody []byte) error {
	// => Lý do gọi ngoài lock: bước parse/format tốn CPU, làm xong trước rồi mới khóa file để giảm thời gian các goroutine khác phải chờ
	normalized, parsedVal := normalizePayload(rawBody, rule.IgnoreKeys)

	// - Lấy mutex riêng cho rule.OutputPath (chỉ khóa cùng 1 file, các file khác vẫn chạy song song bình thường)
	lock := w.getFileLock(rule.OutputPath)
	// - Chống Race Condition khi 2 request cùng khớp 1 rule tới đồng thời (tránh cả 2 cùng thấy file chưa tồn tại rồi ghi đè nhau)
	lock.Lock()
	// defer lock.Unlock(): đảm bảo luôn nhả khóa ở mọi nhánh return (kể cả khi lỗi)
	defer lock.Unlock()

	// - fmt.Errorf(...): tạo ra 1 giá trị error (chưa in gì ra màn hình) để return lên cho hàm cha (HandleResponse) xử lý/in lỗi. Dùng khi hàm thất bại và phải dừng
	// - log.Printf(...): in thẳng ra terminal kèm timestamp, hàm vẫn chạy tiếp bình thường. Dùng để ghi nhận trạng thái chạy ([ORIGIN], [OK], [DIFF!])

	// - Đọc file Origin — xử lý lần đầu tiên
	// - Khi os.ReadFile trả về lỗi, chia 2 trường hợp:
	originBytes, err := os.ReadFile(rule.OutputPath)
	if err != nil {
		// - Lỗi khác NotExist (vd: không có quyền đọc, đường dẫn là thư mục...): dừng ngay và trả lỗi về cho HandleResponse in log
		if !os.IsNotExist(err) {
			// %q và %w không phải tên biến, mà là ký hiệu định dạng (format verb) quy định sẵn của Go — không tự đặt tên khác được (như %x1, %ten)

			// Ký hiệu	Nghĩa								Ví dụ kết quả		Có bắt buộc không?
			// %s		string — in chuỗi bình thường		out/user.json		Dùng cho chuỗi thông thường
			// %q		quoted — in chuỗi có dấu "..."		"out/user.json"		Không bắt buộc, có thể đổi sang %s. Dùng %q để dễ thấy lỗi nếu đường dẫn rỗng "" hoặc thừa khoảng trắng " out.json "
			// %w		wrap — gói err gốc vào lỗi mới		permission denied	Chỉ dùng được trong fmt.Errorf. Có thể thay bằng %v, nhưng mất khả năng truy ngược lỗi gốc bằng errors.Is / errors.As
			return fmt.Errorf("không thể đọc file origin %q: %w", rule.OutputPath, err)
		}

		// - Lỗi NotExist (file chưa tồn tại → lần đầu bắt được API này)
		// - Ghi normalized ra rule.OutputPath bằng writeFileAtomic
		if err := writeFileAtomic(rule.OutputPath, normalized); err != nil {
			return fmt.Errorf("không thể ghi file origin %q: %w", rule.OutputPath, err)
		}

		log.Printf("[ORIGIN] 📌 Đã ghi bản gốc: %s -> %s", rule.Pattern, rule.OutputPath)

		w.notifyAsync(
			rule.Pattern+":origin",
			"📌 API Origin Saved",
			fmt.Sprintf("Đã lưu bản gốc: %s", filepath.Base(rule.OutputPath)),
		)

		// - Thoát hàm
		return nil
	}

	// - Tại sao phải normalizePayload lại originBytes dù lúc ghi đã chuẩn hoá? Phòng trường hợp sau khi tạo file Origin, user sửa config thêm ignore_keys mới (vd thêm "request_id")
	// hoặc tự chỉnh format file Origin. Chuẩn hoá lại cả hai phía theo cùng rule.IgnoreKeys mới đảm bảo so sánh công bằng
	normalizedOrigin, originVal := normalizePayload(originBytes, rule.IgnoreKeys)
	if bytes.Equal(normalizedOrigin, normalized) {
		// - bytes.Equal: so sánh từng byte. Vì JSON đã được sort key và indent đồng nhất, hai JSON giống nhau về dữ liệu sẽ cho ra mảng byte giống hệt nhau
		log.Printf("[OK] ✅ Không có thay đổi: %s", rule.Pattern)
		return nil
	}

	// Phát hiện thay đổi — xuất file Diff & báo Toast

	// - buildDiffPath: Đổi out/users.json → out/users_diff.json
	diffPath := buildDiffPath(rule.OutputPath)

	// - Ghi bản mới vào diffPath (giữ nguyên file Origin không đụng tới; nếu có diff mới hơn ở lần sau thì *_diff.json sẽ được cập nhật bằng bản mới nhất)
	if err := writeFileAtomic(diffPath, normalized); err != nil {
		return fmt.Errorf("không thể ghi file diff %q: %w", diffPath, err)
	}

	// Chỉ ra tối đa 3 đường dẫn JSON bị đổi (vd Thay đổi tại: $.price, $.items[0].name)
	diffHint := summarizeJSONDiff(originVal, parsedVal)

	// - Tại sao log.Printf("[DIFF!] ... %s -> %s (%s)", ...) chỉ dùng %s?
	// 	1) Không dùng %w vì:
	// 	 - Dòng này không có biến err (cả 3 tham số rule.Pattern, diffPath, diffHint đều là string)
	//  2) Dùng %s thay vì %q vì log này in cho người đọc nhìn nhanh
	//   - %s: /api/user -> out/user_diff.json (Thay đổi tại: $.age) (gọn, sạch mắt)
	//   - %q: "/api/user" -> "out/user_diff.json" ("Thay đổi tại: $.age") (rối mắt với nhiều dấu ngoặc kép)
	log.Printf("[DIFF!] ⚠️ Phát hiện thay đổi: %s -> %s (%s)", rule.Pattern, diffPath, diffHint)

	toastMsg := fmt.Sprintf("API: %s\nFile: %s\n%s", rule.Pattern, filepath.Base(diffPath), diffHint)
	w.notifyAsync(rule.Pattern+":diff", "⚠️ API Diff Detected!", toastMsg)

	return nil
}

// + Hàm getFileLock nhận một đường dẫn file và trả về chiếc khoá dành riêng cho file đó. Vì Watcher có field fileLocks là kho chứa "mỗi file một khoá".
// - Phần (w *Watcher) đứng trước tên hàm gọi là receiver: nó gắn hàm này vào kiểu Watcher
// - w đóng vai trò this. Go không có từ khoá this, bạn tự đặt tên. Quy ước là dùng 1–2 chữ cái đầu của tên kiểu (w cho Watcher, c cho Config)
// - *Watcher là pointer receiver: method nhận con trỏ, không nhận bản copy. struct chứa khoá thì không được copy
// - Nếu viết func (w Watcher) không có *, mỗi lần gọi method sẽ là một bản copy của Watcher kèm khoá bị copy, coi như không khoá gì
// => Quy tắc nhanh: method cần sửa struct, hoặc struct chứa mutex, hoặc struct lớn, thì dùng *. Gần như mọi method bạn viết sẽ dùng *
//   - Dấu * trong w *Watcher nghĩa là làm việc trên bản gốc, không phải bản copy. Trong Go, struct bị copy mỗi khi truyền đi. Vì vậy:
//     => w *Watcher (có *): hàm nhận bản gốc
//     => w Watcher (không *): mỗi lần gọi, hàm nhận một bản photo của Watcher
func (w *Watcher) getFileLock(targetPath string) *sync.Mutex {
	// + filepath.Clean: chuẩn hoá đường dẫn
	cleanPath := filepath.Clean(targetPath)

	// - Hàm LoadOrStore trả về 2 giá trị:
	// - actual: chiếc khoá sẽ được dùng (cũ hoặc mới)
	// - loaded: true nếu khoá đã có sẵn từ trước, false nếu vừa được cất vào
	// - LoadOrStore gộp "kiểm tra + cất" thành một thao tác nguyên tử (atomic), không ai chen vào giữa được. Dù 100 goroutine cùng gọi, tất cả đều nhận đúng một chiếc khoá duy nhất
	// - &sync.Mutex{}: tạo giá trị rồi lấy địa chỉ. sync.Mutex{} tạo một mutex mới (dạng struct literal như Config{...}). & ở phía trước nghĩa là lấy địa chỉ của nó, tức là tạo ra con trỏ *sync.Mutex

	// - Ý nghĩa của &sync.Mutex{}
	// + sync.Mutex      // chỉ là tên kiểu, chưa có cái khoá nào cả
	// + sync.Mutex{}    // tạo ra một cái khoá mới

	// Nó tương ứng với:
	// - Mutex           // chỉ là tên class
	// - new Mutex()     // tạo ra một object thật

	// &: lấy địa chỉ, để mọi người dùng chung bản gốc
	// & là cặp với * mà bạn vừa hỏi:
	// * nằm trong kiểu (*sync.Mutex) nghĩa là "đây là con trỏ tới bản gốc".
	// & nằm trước giá trị (&sync.Mutex{}) là hành động tạo ra con trỏ đó.

	// Ngoài ra, hàm đã hứa trả về *sync.Mutex (có *), nên thứ được cất vào tủ cũng phải là &... thì mới khớp kiểu
	actual, _ := w.fileLocks.LoadOrStore(cleanPath, &sync.Mutex{})

	// - Chúng ta đã hứa sẽ trả về một *sync.Mutex. Nên chúng ta phải viết return actual.(*sync.Mutex)
	return actual.(*sync.Mutex)
}

// + Hàm notifyAsync gửi Toast Notification bất đồng bộ kèm cơ chế Cooldown chống spam
func (w *Watcher) notifyAsync(key, title, message string) {
	// - Vì sao cần toastMu: lastToasted là map thường, nhiều request (goroutine) cùng đọc/ghi một lúc là crash (concurrent map writes)
	w.toastMu.Lock()

	// - exists phân biệt "chưa từng bắn thông báo cho key này" với "đã bắn lúc nào đó". Chưa từng thì last là thời gian rỗng, nếu bỏ exists thì phép so sánh thời gian bên dưới sẽ cho kết quả không có ý nghĩa
	last, exists := w.lastToasted[key]

	// Hai chỗ Unlock() thủ công, không dùng defer. Lý do cố tình không dùng defer: nếu dùng defer Unlock(), khoá sẽ bị giữ đến hết hàm, tức là cả lúc go func() bên dưới chạy. Viết thủ công để khoá chỉ giữ trong đoạn ngắn cần thiết (đọc và ghi map)

	// - time.Since(last) là "từ last đến giờ đã trôi qua bao lâu" (kiểu time.Duration), so sánh thẳng với cooldown
	if exists && time.Since(last) < w.cfg.ToastCooldown {
		w.toastMu.Unlock() // thoát sớm: nhả khoá trước khi return
		return
	}

	// - Cập nhật thời gian ngay lúc quyết định bắn, trước khi thật sự hiện toast. Nhờ vậy nếu 5 request cùng tới một lúc, chỉ request đầu tiên qua được cửa, 4 request sau thấy last vừa mới ghi nên bị chặn
	w.lastToasted[key] = time.Now()
	w.toastMu.Unlock()

	go func() {
		if err := sendDesktopNotification(title, message); err != nil {
			log.Printf("⚠️ Không thể hiển thị Toast: %v", err)
		}
	}()
}

// + Hàm sendDesktopNotification bắn thông báo desktop:
// - Trên macOS (darwin): gọi thẳng osascript (truyền title & message qua argv để an toàn với dấu nháy và xuống dòng), vì beeep v0.12 hay bị macOS mới ẩn ngầm với binary CLI
// - Trên Windows/Linux: dùng beeep.Notify như mặc định
func sendDesktopNotification(title, message string) error {
	if runtime.GOOS == "darwin" {
		script := "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run"
		return exec.Command("osascript", "-e", script, title, message).Run()
	}
	return beeep.Notify(title, message, "")
}

// ============================================================================
// Các hàm xử lý HTTP, Giải nén & Chuẩn hóa JSON (Pure / Reusable Functions)
// ============================================================================

// + Hàm này nhận vào HTTP method của request ("GET", "POST"...) và trả lời câu hỏi "request này có đáng để theo dõi không?". Bốn method OPTIONS, HEAD, CONNECT, TRACE trả false, mọi method còn lại trả true
func isTrackableMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodOptions, http.MethodHead, http.MethodConnect, http.MethodTrace:
		return false
	default:
		return true
	}
}

// + Hàm shouldInspectResponse là người gác cổng. Mỗi response từ server về đều qua đây trước, và chỉ response nào trả true mới được tiếp tục đọc body, giải nén, so sánh. Hai tham số do goproxy truyền vào:
// - resp *http.Response: response từ server (status, header, body)
// - ctx *goproxy.ProxyCtx: ngữ cảnh của lượt này. ctx.Req là request gốc trình duyệt đã gửi, cần nó để biết method và URL
func shouldInspectResponse(resp *http.Response, ctx *goproxy.ProxyCtx) bool {
	// resp == nil khi Server sập, mất mạng, timeout. goproxy vẫn gọi hàm này nhưng truyền nil
	// resp.Body == nil khi	Response không có body
	// ctx == nil khi gọi sai cách (hiếm)
	// ctx.Req == nil khi ngữ cảnh thiếu request gốc
	// ctx.Req.URL == nil khi Request thiếu URL
	if resp == nil || resp.Body == nil || ctx == nil || ctx.Req == nil || ctx.Req.URL == nil {
		return false
	}

	// Lọc method
	if !isTrackableMethod(ctx.Req.Method) {
		return false
	}

	// Lọc status code
	if resp.StatusCode < 200 || resp.StatusCode >= 300 ||
		resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusNotModified {
		return false
	}
	return true
}

// + Hàm extractResponseBody đọc an toàn toàn bộ stream với giới hạn dung lượng, khôi phục nguyên trạng resp.Body cho trình duyệt và giải nén gzip/deflate nếu có
func extractResponseBody(resp *http.Response, maxBytes int64) ([]byte, error) {
	// Vòi nước (resp.Body) ──► hứng hết vào xô	──► rawBytes
	//                         ┌─────────────────────┴───────────┐
	//           Lắp vòi mới từ xô cho trình duyệt     Proxy dùng xô để so sánh
	//           (resp.Body = NopCloser(...))

	// ===== Tóm tắt luồng =====
	// Hứng body (tối đa max+1 byte)
	//   ├─ lỗi đọc        → gắn lại phần đã có, báo lỗi
	//   ├─ quá lớn        → nối [đã hứng]+[còn lại] cho trình duyệt, báo lỗi (bỏ qua so sánh)
	//   └─ vừa đủ         → gắn lại bản gốc cho trình duyệt
	//                        → giải nén (gzip/deflate) → trả JSON cho proxy so sánh

	// Đoạn 1: hứng nước, có giới hạn
	origBody := resp.Body

	// - io.ReadAll: đọc hết luồng vào []byte
	// - io.LimitReader(..., maxBytes+1): van chặn, chỉ cho chảy tối đa maxBytes+1 byte. Server trả file 2GB thì proxy cũng chỉ hứng chừng đó, không tràn RAM
	// - Vì sao +1? Để phát hiện vượt giới hạn. Giả sử maxBytes = 10: Đọc ra đúng 11 byte → chắc chắn body dài hơn 10 (nếu chỉ cho đọc 10 thì không phân biệt được "vừa đúng 10" với "còn nữa")
	rawBytes, err := io.ReadAll(io.LimitReader(origBody, maxBytes+1))

	// Đoạn 2: đọc lỗi giữa chừng
	if err != nil {
		origBody.Close()
		// io.NopCloser(...): resp.Body bắt buộc phải có cả Read lẫn Close. Luồng từ bytes không cần đóng, nên io.NopCloser ("no-op closer") bọc thêm một hàm Close() không làm gì cho đủ bộ
		// bytes.NewReader(rawBytes): biến []byte thành luồng có thể đọc (một cái vòi mới từ xô)
		resp.Body = io.NopCloser(bytes.NewReader(rawBytes))
		return nil, err
	}

	// Đoạn 3: Nếu vượt quá dung lượng cho phép: nối lại phần đã đọc + phần còn lại trả về cho trình duyệt
	if int64(len(rawBytes)) > maxBytes {
		// + Tình huống: proxy đã hứng maxBytes+1 byte rồi mới biết là quá lớn, nhưng phần còn lại vẫn nằm trong vòi gốc. Trình duyệt cần nhận trọn vẹn nên phải nối hai nguồn:
		// => [phần đã hứng trong xô] + [phần còn chảy trong vòi gốc]  →  trình duyệt

		// + Đây là 1 Struct không tên có 2 field, và đang được điền giá trị luôn:
		// resp.Body có kiểu io.ReadCloser cần thỏa Read + Close. MultiReader chỉ có Read, không có Close. Nên chúng ta tạo nhanh một struct tại chỗ ghép 2 thứ:
		resp.Body = struct { // ← Nửa 1: Định nghĩa "khuôn" (struct không tên)
			io.Reader // Phần Read lấy từ MultiReader -> khả năng đọc lấy từ luồng nối [phần đã hứng] + [phần còn lại]
			io.Closer // Phần Close lấy từ origBody (đóng vòi gốc)
		}{ // ← Nửa 2: Tạo một cái từ khuôn đó và điền giá trị. Tên field khi nhúng chính là tên kiểu, vì vậy mới viết được Reader: và Closer: ở nửa 2.
			// - io.MultiReader(a, b): nối nhiều luồng thành một luồng: đọc hết a rồi tự sang b
			Reader: io.MultiReader(bytes.NewReader(rawBytes), origBody),
			Closer: origBody, // Close() của struct này sẽ đóng origBody; bên đọc resp.Body (goproxy/trình duyệt) gọi khi đọc xong
		}

		return nil, fmt.Errorf("kích thước body vượt quá giới hạn %d bytes", maxBytes)
	}

	// Đã hứng hết body vào rawBytes, đóng vòi gốc được rồi
	origBody.Close()

	// Đoạn 4: Lắp vòi mới từ xô cho trình duyệt. Lưu ý đây là bản nén nguyên gốc (rawBytes), vì trình duyệt tự biết giải nén theo header Content-Encoding
	resp.Body = io.NopCloser(bytes.NewReader(rawBytes))

	// Đoạn 5: Giải nén để proxy đọc được JSON thật. Header Content-Encoding: Lấy loại nén của body từ header
	encoding := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))

	var reader io.Reader

	// Nhớ HandleRequest đã ép server chỉ dùng gzip/deflate, nên chỉ cần xử lý 2 loại này. Không nén thì trả rawBytes luôn
	switch encoding {
	// + Ý nghĩa của đoạn bytes.NewReader(rawBytes): Nó biến []byte (dữ liệu nằm yên) thành một luồng có thể đọc dần (io.Reader)
	// Nhiều hàm trong Go (gzip.NewReader, io.ReadAll, json.NewDecoder...) chỉ nhận luồng, không nhận thẳng []byte. bytes.NewReader là cái "ống nối" để đưa dữ liệu có sẵn vào các hàm đó

	// ===== Ví dụ dễ hình dung: xô nước và vòi =====
	// - rawBytes là xô nước đã đầy
	// - bytes.NewReader(rawBytes) là gắn một cái vòi vào xô. Nước chảy ra từ vòi, vòi nhớ "đã chảy tới đâu"
	// - Gắn thêm vòi thứ hai vào cùng xô thì được vòi mới, chảy từ đầu, không ảnh hưởng vòi cũ

	case "gzip":
		// - gzip.NewReader: Đọc ngay phần đầu (header) của dữ liệu để xác nhận đúng định dạng gzip. Nếu dữ liệu hỏng hoặc không phải gzip, nó báo lỗi ngay từ bước này
		gr, err := gzip.NewReader(bytes.NewReader(rawBytes))

		// fmt.Errorf("...: %w", err): tạo lỗi mới kèm lỗi gốc bên trong (%w = wrap). Giống new Error("...", { cause: err }) của JS
		if err != nil {
			return nil, fmt.Errorf("lỗi tạo gzip reader: %w", err)
		}

		defer gr.Close()

		reader = gr
	case "deflate":
		// - flate.NewReader: Thằng này thì lười hơn gzip.NewReader. Nó chỉ tạo reader, chưa đọc gì. Dữ liệu deflate thô cũng không có header để kiểm tra trước
		fr := flate.NewReader(bytes.NewReader(rawBytes))

		defer fr.Close()

		reader = fr
	default:
		return rawBytes, nil
	}

	// - Đọc toàn bộ nội dung đã giải nén từ reader, nhưng tối đa maxBytes byte, rồi trả kết quả ([]byte, error) ra khỏi hàm trùng đúng chữ ký của hàm extractResponseBody

	// Lớp								Vai trò																Hình dung
	// reader							Luồng tự giải nén khi đọc (tạo từ gzip.NewReader)					Vòi nước đã gắn máy lọc
	// io.LimitReader(reader, maxBytes)	Bọc reader lại, chỉ cho chảy tối đa maxBytes byte rồi giả vờ hết	Van chặn ở đầu vòi
	// io.ReadAll(...)					Hứng hết nước chảy ra vào một cái xô []byte							Xô hứng
	// return							Trả thẳng xô và (nếu có) lỗi										Đưa xô cho người gọi
	return io.ReadAll(io.LimitReader(reader, maxBytes))
}

// + Hàm normalizePayload nhận body thô ([]byte) và trả về 2 thứ:
// - Bản chuẩn hoá ([]byte): JSON đã bỏ key động, sắp xếp key theo alphabet, thụt lề đẹp. Dùng để so sánh và ghi ra file
// - Bản đã parse (any): cây dữ liệu để summarizeJSONDiff tìm chỗ khác
// => Mục đích: hai response cùng nội dung nhưng khác thứ tự key, khác khoảng trắng, hay khác timestamp thì sau khi chuẩn hoá phải giống hệt từng byte, nếu không lần nào cũng báo diff giả
func normalizePayload(raw []byte, ignoreKeys map[string]bool) ([]byte, any) {
	// ① Body rỗng thì thoát sớm
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return trimmed, nil
	}

	// ② Parse bằng Decoder và UseNumber
	// - bytes.NewReader(trimmed): Biến []byte thành luồng đọc (io.Reader) vì json.NewDecoder chỉ nhận luồng, không nhận thẳng []byte
	// - json.NewDecoder(...): Tạo một Decoder: đối tượng đọc JSON từ luồng và đổi thành dữ liệu Go. Nó giữ trạng thái đọc bên trong, nên có thể gắn thêm tuỳ chọn trước khi đọc
	// - json.Unmarshal cũng parse được, nhưng dùng Decoder mới có UseNumber()
	// - UseNumber quan trọng: mặc định Go đổi mọi số JSON thành float64, mà float64 làm mất độ chính xác với số nguyên lớn (ví dụ ID 12345678901234567890 bị làm tròn)
	// - &data: truyền địa chỉ để Decode điền kết quả vào. data kiểu any, nên JSON thành map[string]any, []any
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()

	var data any
	// ③ Không phải JSON thì trả nguyên văn
	// - decoder.Decode(&data): Lúc này mới thực sự đọc và parse
	if err := decoder.Decode(&data); err != nil {
		// - HTML hay plain text thì parse lỗi, hàm trả lại bản đã trim và nil cho phần cây. Không phải JSON là tình huống bình thường, không phải sự cố
		return trimmed, nil
	}

	// ④ Bỏ key động
	if len(ignoreKeys) > 0 {
		data = stripIgnoredKeys(data, ignoreKeys)
	}

	// ⑤ Format lại, và đây là chỗ "sắp xếp key" xảy ra
	// - MarshalIndent giống JSON.stringify(data, null, 2). Điểm hay: khi xuất map, Go tự sắp xếp key theo alphabet, nên thứ tự key trong response không còn ảnh hưởng
	formatted, err := json.MarshalIndent(data, "", "  ")

	// ⑥ Trả 2 giá trị, kể cả khi format lỗi
	if err != nil {
		return trimmed, data
	}
	return formatted, data
}

// + Hàm stripIgnoredKeys nhận một cục JSON đã parse (có thể lồng nhiều tầng) và trả về bản đã xoá hết các key nằm trong danh sách bỏ qua (như timestamp, requestId), ở mọi độ sâu
// Nó dùng đệ quy: gặp object thì duyệt từng key, gặp mảng thì duyệt từng phần tử, và mỗi con lại gọi chính hàm này
func stripIgnoredKeys(v any, ignoreKeys map[string]bool) any {
	// Chữ type ở đây là từ khoá. Viết v.(type) ngoài switch là lỗi compile. Trong đó val là biến mới, type hỏi "v là kiểu gì?". v.(type) chính là họ hàng của actual.(*sync.Mutex)
	switch val := v.(type) {

	// v là object → val có kiểu map[string]any
	case map[string]any:
		// Ví dụ:
		// val := map[string]any{
		//     "name":      "An",
		//     "timestamp": 111,
		//     "address":   map[string]any{"city": "HCM", "timestamp": 222},
		// }
		// => Mục tiêu: xoá mọi key timestamp, kể cả key nằm sâu bên trong address

		// + Bước 0: tạo map rỗng để hứng kết quả. Lúc này: cleaned = {}

		// + Bước 1: duyệt từng key (thứ tự có thể khác, nhưng kết quả như nhau)
		// Lượt		k	            child				 ignoreKeys[ToLower(k)]			Việc xảy ra
		// 1		"name"		    "An"				 false	                        Không bị ignore → cleaned["name"] = stripIgnoredKeys("An") → chuỗi rơi vào default, trả nguyên "An"
		// 2		"timestamp"	    111	                 true	                        continue → bỏ qua, không chép sang cleaned
		// 3		"address"	    {city, timestamp}	 false	                        Không bị ignore → gọi lại chính hàm với child (xem bước 2)

		// Bước 2: lượt 3 đi sâu vào address (đệ quy)
		// stripIgnoredKeys chạy lại từ đầu với val = {"city": "HCM", "timestamp": 222}:
		// k				Việc xảy ra
		// "city"			Giữ lại → cleaned2["city"] = "HCM"
		// "timestamp"		continue → bỏ
		// => Trả về {"city": "HCM"}, rồi quay lại bước 1 và gán cleaned["address"] = {"city": "HCM"}

		// Kết quả cuối cùng:
		// {
		//   "name": "An",
		//   "address": { "city": "HCM" }
		// }

		// - make với tham số thứ hai là dung lượng dự trù: báo trước sẽ chứa tối đa len(val) phần tử để Go cấp phát một lần, khỏi phải nới rộng nhiều lần
		// - Nếu bỏ len(val) thì code vẫn hoạt động hoàn toàn bình thường. Việc có thêm len(val) báo trước  "mình sắp bỏ khoảng chừng bấy nhiêu phần tử vào", để Go cấp phát đủ chỗ một lần. Không báo thì map bắt đầu nhỏ, rồi cứ đầy lại phải nới rộng và chép dữ liệu sang chỗ mới, lặp lại nhiều lần
		cleaned := make(map[string]any, len(val))

		// - range trên map trả key và value (khác với slice là chỉ số và phần tử)
		for k, child := range val {
			// Kiểm tra k có trong danh sách → true → continue (bỏ key này)
			if ignoreKeys[strings.ToLower(k)] {
				continue
			}

			// - Giá trị con (child) được đệ quy xử lý tiếp
			cleaned[k] = stripIgnoredKeys(child, ignoreKeys)
		}
		return cleaned

	// v là mảng   → val có kiểu []any
	case []any:
		// Ví dụ:
		// val := []any{
		//     map[string]any{"id": 1, "timestamp": 111},
		//     map[string]any{"id": 2, "timestamp": 222},
		// }

		// Lượt	i	item					Việc xảy ra
		// 1	0	{id:1, timestamp:111}	Làm sạch → {id:1}, ghi đè vào val[0]
		// 2	1	{id:2, timestamp:222}	Làm sạch → {id:2}, ghi đè vào val[1]

		// Kết quả cuối cùng:
		// [ {id:1}, {id:2} ]   ← vẫn là mảng cũ, chỉ có phần tử bên trong được thay

		// Chỉ cần thay từng phần tử bằng bản đã làm sạch, mảng không bị đổi độ dài. Khác nhánh object (tạo map mới), nhánh này ghi đè thẳng lên slice gốc, vì slice chia sẻ mảng bên dưới
		for i, item := range val {
			val[i] = stripIgnoredKeys(item, ignoreKeys)
		}
		return val

	// Chuỗi, số, bool, nil không có key con nên trả nguyên xi. Đây cũng là điều kiện dừng của đệ quy
	default:
		return v
	}
}

// + Hàm summarizeJSONDiff nhận JSON cũ và JSON mới (đã parse), trả về một câu tóm tắt ngắn cho biết chỗ nào khác nhau, dùng để hiện trong log và toast
func summarizeJSONDiff(oldVal, newVal any) string {
	// normalizePayload trả nil cho giá trị khi body không phải JSON (HTML, plain text...). Lúc đó không có cấu trúc để so từng key, nên chỉ báo chung chung
	if oldVal == nil || newVal == nil {
		return "Nội dung phản hồi thay đổi"
	}

	var diffs []string

	// - collectDiffPaths cần append thêm vào diffs. append có thể trả về slice mới, nên phải gán lại. Nhưng hàm con không có cách gán lại biến của hàm cha, trừ khi nhận con trỏ tới biến đó
	// - &diffs địa chỉ của biến diffs (kiểu *[]string)
	// - Bên trong hàm con sẽ ghi *out = append(*out, path): "mở ngăn tủ lấy slice, append, rồi cất lại vào đúng ngăn đó". Nhờ vậy hàm cha thấy diffs đã được thêm phần tử
	// - "$": điểm bắt đầu của đường dẫn, theo quy ước JSONPath ($ là gốc). Các tầng sâu hơn sẽ nối thêm: $.user.name, $.items[2]
	// - 3: tối đa ghi 3 khác biệt, để toast không dài lê thê
	collectDiffPaths("$", oldVal, newVal, &diffs, 3)

	if len(diffs) == 0 {
		return "Thay đổi cấu trúc dữ liệu"
	}

	return "Thay đổi tại: " + strings.Join(diffs, ", ")
}

// - path: đường dẫn hiện tại (bắt đầu từ "$" ở summarizeJSONDiff)
// - a, b any: giá trị bản cũ và bản mới tại vị trí path
// - out *[]string: con trỏ tới slice kết quả của hàm cha (dùng *out = append(*out, ...) để mọi tầng đệ quy cùng ghi vào 1 slice duy nhất)
// - maxDiffs: số khác biệt tối đa cần lấy (mặc định 3 để log/toast không bị dài lê thê)
func collectDiffPaths(path string, a, b any, out *[]string, maxDiffs int) {
	// - Đã gom đủ số khác biệt cần thiết → thoát ngay, không đi sâu thêm
	if len(*out) >= maxDiffs {
		return
	}

	// ===== Tại sao phải viết là *out = append(*out, path) mà không phải viết là out = append(*out, path) =====
	// - Vì out và *out là 2 kiểu hoàn toàn khác nhau:
	// - out có kiểu *[]string → là con trỏ (tờ giấy ghi địa chỉ ngăn tủ)
	// - *out có kiểu []string → là slice thật nằm bên trong ngăn tủ đó
	// - Mà append(*out, path) trả về kiểu []string (một slice):
	// - ❌ out = append(*out, path) → lỗi compile ngay vì đang nhét []string vào biến kiểu *[]string
	// - ✅ *out = append(*out, path) → đúng kiểu ([]string gán vào []string)

	// ===== Ví dụ =====
	// + Giả sử biến diffs của hàm cha nằm ở ngăn số 5, và out là tờ giấy ghi "ngăn 5":
	// *out = append(*out, path)
	// ↑           ↑
	// │           └─ 1. Mở Ngăn 5 lấy slice ra, thêm path vào → được slice mới
	// └─ 2. Cất slice mới đó NGƯỢC LẠI vào Ngăn 5
	// => Nhờ dấu * ở vế trái, biến diffs gốc ở hàm cha (summarizeJSONDiff) mới thực sự được cập nhật

	switch va := a.(type) {
	// Case 1: a là JSON Object (case map[string]any)
	case map[string]any:
		vb, ok := b.(map[string]any)
		// - a là object {...} nhưng b không phải object (vd b là null, mảng hoặc chuỗi) → báo khác ngay tại path và dừng nhánh này
		if !ok {
			// - Ví dụ tại path = "$.user":
			// - Bản cũ a: {"name": "An"} (object)
			// - Bản mới b: null (không phải object → ok == false)

			// - Nếu chỉ return (không append): hàm bỏ qua luôn $.user như thể không có gì thay đổi → mất thông tin diff (toast không báo $.user)
			// - append: ghi nhận "$.user" vào danh sách khác biệt để hiện lên log/toast (Thay đổi tại: $.user)
			*out = append(*out, path)
			return
		}

		// - Gom hợp nhất toàn bộ key của va và vb rồi sắp xếp
		keys := make([]string, 0, len(va)+len(vb))
		// - seen là Set đánh dấu các key đã đưa vào keys (để tránh thêm trùng key xuất hiện ở cả va và vb)
		seen := make(map[string]bool)
		// - Đưa toàn bộ key của object cũ (va) vào keys và đánh dấu đã thấy
		for k := range va {
			keys = append(keys, k)
			seen[k] = true
		}

		// - Đưa thêm các key chỉ có ở object mới (vb) mà chưa thấy ở va
		for k := range vb {
			if !seen[k] {
				keys = append(keys, k)
			}
		}

		// - sort.Strings(keys): sắp xếp key theo alphabet A→Z. Lý do: map trong Go duyệt theo thứ tự ngẫu nhiên; sort trước giúp kết quả luôn ổn định giữa mọi lần chạy
		sort.Strings(keys)

		for _, k := range keys {
			if len(*out) >= maxDiffs {
				return
			}
			// - subPath: nối thêm .key (vd "$" → "$.user"). Ghép đường dẫn con cho key k đang xét (vd path = "$.user", k = "age" → subPath = "$.user.age")
			subPath := path + "." + k
			// - Lấy giá trị của key k từ object cũ (va) và object mới (vb), kèm cờ bool báo key có tồn tại hay không
			valA, inA := va[k]
			valB, inB := vb[k]
			// - !inA || !inB: key bị xoá (có ở a, mất ở b) hoặc thêm mới (không có ở a, mới xuất hiện ở b) → ghi subPath vào *out rồi continue
			// - Tại sao phải lấy thêm inA, inB? Để phân biệt 2 trường hợp mà val đều bằng nil
			// - VD:
			// - {"email": null} → val = nil, in = true (key có tồn tại, giá trị là null)
			// - {} → val = nil, in = false (key không tồn tại)
			if !inA || !inB {
				*out = append(*out, subPath)
				continue
			}
			// - Có ở cả 2 bên → gọi đệ quy kiểm tra sâu giá trị bên trong valA và valB
			collectDiffPaths(subPath, valA, valB, out, maxDiffs)
		}

	// Case 2: a là JSON Array (case []any). Nó chỉ có 3 tình huống có thể xảy ra:
	// ===== Tình huống 1: Bản mới b không còn là mảng nữa (!ok) =====
	// - a = [10, 20] (mảng dài 2)
	// - b = null (không phải mảng → ok = false, lenSlice(b) = 0)
	// => Vào nhánh if → ghi "$.items (len 2->0)" vào *out → return dừng luôn

	// ===== Tình huống 2: Cả hai là mảng, nhưng khác độ dài (len(va) != len(vb)) =====
	// - a = [10, 20] (dài 2)
	// - b = [10, 20, 30] (dài 3)
	// => Vào nhánh if → ghi "$.items (len 2->3)" vào *out → return dừng luôn (khỏi so từng phần tử vì độ dài đã lệch)

	// ===== Tình huống 3: Cả hai là mảng và cùng độ dài → chạy xuống vòng for =====
	// - a = [{"price": 100}, {"price": 200}]
	// - b = [{"price": 100}, {"price": 999}]
	// - Vòng for i := range va ghép từng cặp phần tử cùng vị trí rồi gọi lại chính collectDiffPaths với đường dẫn có gắn [i]:

	// 1) i = 0: gọi collectDiffPaths("$.items[0]", {"price": 100}, {"price": 100}, ...)
	// → đi vào nhánh map → price giống nhau → không ghi gì

	// 2) i = 1: gọi collectDiffPaths("$.items[1]", {"price": 200}, {"price": 999}, ...)
	// → đi vào nhánh map → so key price ("$.items[1].price") → 200 != 999 → ghi "$.items[1].price" vào *out

	// => Dòng if len(*out) >= maxDiffs { return } trong vòng for chỉ để dừng sớm: nếu mảng dài 1000 phần tử mà mới tới i = 5 đã tìm đủ 3 khác biệt thì thoát ngay, không duyệt 995 phần tử còn lại
	case []any:
		vb, ok := b.([]any)
		// - Nếu b không phải mảng hoặc 2 mảng khác độ dài → ghi luôn dạng $.items (len 2->3) rồi dừng nhánh này (dùng lenSlice(b) để trả về 0 an toàn nếu b không phải mảng)
		if !ok || len(va) != len(vb) {
			*out = append(*out, fmt.Sprintf("%s (len %d->%d)", path, len(va), lenSlice(b)))
			return
		}
		// - Nếu cùng là mảng và cùng độ dài → duyệt từng chỉ số i, gọi đệ quy với đường dẫn $.items[0], $.items[1]...
		for i := range va {
			if len(*out) >= maxDiffs {
				return
			}
			collectDiffPaths(fmt.Sprintf("%s[%d]", path, i), va[i], vb[i], out, maxDiffs)
		}

	// Case mặc định: Giá trị nguyên thủy (default: string, number, bool, nil)
	default:
		// - Vì sao không viết thẳng a != b cho nhanh? Vì a và b có kiểu any. Trong Go, nếu lỡ một bên là map hoặc slice (ví dụ a = nil rơi vào nhánh default, còn b = []any{1, 2}), viết a != b sẽ panic (crash) ngay lúc chạy. Ép sang string bằng fmt.Sprintf("%v", ...) giúp so sánh an toàn mọi kiểu mà không bao giờ crash
		// - Ép cả hai sang chuỗi %v để so sánh; nếu khác thì ghi path vào *out. Nhánh này cũng là điều kiện dừng của đệ quy (và tự bắt luôn trường hợp a là giá trị đơn như nil/123 còn b là object/mảng)
		if fmt.Sprintf("%v", a) != fmt.Sprintf("%v", b) {
			*out = append(*out, path)
		}
	}
}

// => Công thức chung của Go: Mẫu chung của Go: "giá trị" + "có hợp lệ không" tách thành 2 biến, thay cho việc trả undefined/null như JS.
func lenSlice(v any) int {
	// Nếu v là mảng JSON (ok == true) thì lấy độ dài, không phải thì trả 0
	if s, ok := v.([]any); ok {
		return len(s)
	}
	return 0
}

// ============================================================================
// Các hàm quản lý File I/O & Parse Cấu hình động
// ============================================================================

// + Hàm writeFileAtomic ghi content ra file targetPath theo kiểu: file đích hoặc là có đầy đủ nội dung mới, hoặc giữ nguyên nội dung cũ. Không bao giờ ở trạng thái ghi dở
// - Hàm writeFileAtomic ghi ra file tạm trước, xong xuôi mới đổi tên thành file đích. Đổi tên (rename) trên cùng ổ đĩa là thao tác nguyên tử (atomic) diễn ra tức thì trong một bước, không bị cắt ngang giữa chừng nên không có trạng thái file hỏng
func writeFileAtomic(targetPath string, content []byte) error {
	// Luồng tóm tắt: tạo thư mục → tạo file tạm → [hẹn: lỗi thì xoá file tạm] → ghi → Sync → đóng → chmod → rename → tmpPath="" (huỷ lệnh dọn)

	// ① Đảm bảo thư mục tồn tại
	// VD: "out/users.json" → "out"
	dir := filepath.Dir(targetPath)
	// - MkdirAll giống mkdir -p (tạo cả thư mục cha nếu như thư mục cha chưa tồn tại, đã có thì thôi)
	// - 0755 là quyền truy cập kiểu Unix
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	// ② Tạo file tạm cùng thư mục với file đích
	// - CreateTemp tạo file với tên ngẫu nhiên, dấu * được thay bằng chuỗi ngẫu nhiên (ví dụ .tmp-839201).
	// - Phải cùng thư mục dir vì rename chỉ nguyên tử (atomic) diễn ra tức thì trong một bước, không bị cắt ngang giữa chừng khi cùng ổ đĩa; khác ổ đĩa thì nó thất bại hoặc phải copy
	tmpFile, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	// - Trả về đường dẫn của file tạm vừa tạo, ví dụ "out/.tmp-839201"
	tmpPath := tmpFile.Name()

	// ③ defer dọn rác
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()
	// => Đây là defer dùng hàm ẩn danh (closure): func() { ... }() định nghĩa một hàm tại chỗ rồi gọi luôn (dấu () ở cuối). Ý nghĩa: "khi hàm kết thúc, nếu tmpPath còn giá trị thì xoá file tạm"
	// => Bất kỳ bước nào bên dưới lỗi và return err, file tạm không bị bỏ lại trong thư mục
	// => _ = nghĩa là bỏ qua lỗi của chính việc xoá
	// Điểm hay: closure nhìn thấy biến tmpPath theo thời điểm chạy defer, không phải thời điểm khai báo. Nên dòng cuối tmpPath = "" làm defer thấy rỗng và bỏ qua việc xoá (xem bước ⑦)

	// ④ Ghi nội dung, ép xuống đĩa, đóng file
	// - Write ghi vào bộ nhớ đệm của hệ điều hành (trả 2 giá trị, số byte đã ghi bị _ bỏ đi)
	if _, err := tmpFile.Write(content); err != nil {
		_ = tmpFile.Close() // Đóng để không rò rỉ file đang mở rồi mới return
		return err
	}
	// - Sync ép dữ liệu xuống ổ đĩa thật. Không có nó, hệ điều hành có thể còn giữ dữ liệu trong RAM, mất điện là mất. Đây là bước đảm bảo "file tạm thực sự đầy đủ" trước khi đổi tên
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close() // Đóng để không rò rỉ file đang mở rồi mới return
		return err
	}
	// - Close đóng file
	if err := tmpFile.Close(); err != nil {
		return err
	}

	// ⑤ Đặt quyền file
	// - CreateTemp phía trên mặc định tạo file với quyền 0600 (chỉ chủ sở hữu đọc/ghi, vì lý do bảo mật).
	// - Ở đây muốn file thành phẩm 0644 (người khác đọc được) nên đổi lại trước khi đổi tên
	if err := os.Chmod(tmpPath, 0644); err != nil {
		return err
	}

	// ⑥ Đổi tên file tạm thành file đích, ghi đè file đích nếu có
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}

	// ⑦ Rename xong thì file tạm không còn tồn tại (đã biến thành file đích). Nếu để defer chạy os.Remove(tmpPath) thì hoặc báo lỗi vô nghĩa, hoặc tệ hơn là xoá nhầm. Gán tmpPath = "" để defer biết "không cần dọn nữa"
	tmpPath = ""
	return nil
}

// + Hàm buildDiffPath nhận đường dẫn file bản gốc, trả về đường dẫn file diff tương ứng bằng cách chèn _diff vào trước phần đuôi file
func buildDiffPath(targetPath string) string {
	// VD: targetPath là "out/users.json". Lấy ra đuôi file => ".json"
	ext := filepath.Ext(targetPath)

	if ext == "" {
		return targetPath + "_diff.json"
	}

	// - Nó cắt đúng chuỗi ext ở cuối (nếu có). Nếu chuỗi không kết thúc bằng ext thì trả nguyên xi, không cắt nhầm
	// VD: strings.TrimSuffix("out/users.json", ".json")   // "out/users"
	return strings.TrimSuffix(targetPath, ext) + "_diff" + ext
}

// + Hàm parseRulesJSON hỗ trợ cả định dạng chuỗi đơn giản {"/api": "./out.json"} lẫn định dạng object nâng cao {"/api": {"output": "./out.json", "methods": ["GET"], "ignore_keys": ["timestamp"]}}
func parseRulesJSON(raw []byte, cfg Config) ([]Rule, error) {
	// - Tại sao dùng json.RawMessage mà không dùng thẳng map[string]string hay map[string]RuleConfigJSON
	// - json.RawMessage: chỉ tách lớp key ở ngoài, giữ nguyên từng value ở dạng JSON thô để vòng lặp bên dưới tự thử parse từng kiểu

	// - json.Unmarshal chính là JSON.parse() của Go: nó đọc dữ liệu JSON thô ([]byte) rồi đổ dữ liệu vào một biến Go (struct, map, string...)
	// - Ngược lại của json.Unmarshal là json.Marshal — tương đương JSON.stringify()
	var rawMap map[string]json.RawMessage

	// - Tham số 1 (rawBytes): chuỗi JSON dạng []byte
	// - Tham số 2 (&rawMa): bắt buộc có dấu & (con trỏ). Go không trả kết quả qua return mà ghi thẳng vào biến gốc; thiếu & là truyền bản copy nên Unmarshal báo lỗi ngay
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return nil, err
	}

	var rules []Rule
	// Duyệt từng pattern và bỏ qua key rỗng
	for pattern, msg := range rawMap {
		// Nếu trong JSON có key rỗng "" hoặc toàn khoảng trắng "   " → bỏ qua
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}

		// - Thử parse kiểu chuỗi đơn giản trước
		var simpleTarget string
		// - Nếu msg là chuỗi (vd "./out/users.json" hoặc "") → Unmarshal thành công → tạo Rule
		// - Nếu msg là object {...} → Unmarshal vào string sẽ báo lỗi → đi tiếp xuống bước dưới
		// - Nếu msg là chuỗi JSON hợp lệ thì bóc nội dung chuỗi đó đổ vào simpleTarget, không phải thì báo lỗi
		if err := json.Unmarshal(msg, &simpleTarget); err == nil {
			rules = append(rules, buildRule(pattern, simpleTarget, nil, cfg.IgnoreKeys, cfg.OutputDir))
			continue
		}

		// - Nếu không phải chuỗi, parse kiểu object nâng cao
		var adv RuleConfigJSON

		// - Nếu msg không phải object hợp lệ (vd user viết nhầm số 123 hoặc mảng ["GET"]) → dừng và trả về lỗi
		if err := json.Unmarshal(msg, &adv); err != nil {
			return nil, fmt.Errorf("rule %q không hợp lệ: %w", pattern, err)
		}

		// - Nối 2 slice: cfg.IgnoreKeys (key bỏ qua chung từ CLI -ignore-keys) + adv.IgnoreKeys (key bỏ qua riêng của rule này trong rules.json)
		// - slices.Concat luôn cấp phát một slice mới độc lập (trả về nil nếu cả 2 đều rỗng) → không làm thay đổi cfg.IgnoreKeys gốc, tránh các rule sau bị dính nhầm key của rule này
		combinedIgnore := slices.Concat(cfg.IgnoreKeys, adv.IgnoreKeys)

		// - Đẩy Rule vừa tạo vào cuối slice rules và gán lại vào rule (vì append có thể trả về slice mới khi vượt sức chứa)
		rules = append(rules, buildRule(pattern, adv.Output, adv.Methods, combinedIgnore, cfg.OutputDir))
	}
	return rules, nil
}

// + Hàm parseInlineRules có nhiệm vụ chuyển chuỗi rule truyền nhanh từ CLI (cờ -watch, phân tách bằng dấu ,) thành danh sách []Rule chuẩn hoá
// Ví dụ: -watch "auction-section-list=./output/auction.json,/api/v1/users"
// - inline: chuỗi user nhập ở CLI, ví dụ "/api/a=./out/a.json, /api/b"
// - cfg: cấu hình chung, hàm chỉ dùng 2 trường: cfg.IgnoreKeys, cfg.OutputDir
func parseInlineRules(inline string, cfg Config) []Rule {
	// Bước 1: Kiểm tra đầu vào rỗng
	if strings.TrimSpace(inline) == "" {
		return nil
	}

	// Bước 2: Tách chuỗi theo dấu phẩy
	var rules []Rule
	// - Tách thành từng rule nhỏ
	entries := strings.Split(inline, ",")
	for _, entry := range entries {
		// - Dọn khoảng trắng hai đầu và bỏ qua các mục rỗng (ví dụ user gõ thừa dấu phẩy: "/a,,/b,")
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		// - Tách pattern và target bằng dấu =
		// - Vì sao dùng SplitN(..., 2) thay vì Split? Để nếu target có chứa dấu = (vd "/api=./out/a=1.json") thì không bị cắt vỡ thành 3 phần. (Lưu ý phụ: ngược lại, nếu pattern có query string chứa = mà không ghi =target, vd "/users?page=1", nó vẫn bị cắt nhầm thành pattern="/users?page" và target="1".)
		var pattern, target string
		// strings.SplitN(entry, "=", 2): Để cắt tại dấu = đầu tiên thành tối đa 2 phần:
		if parts := strings.SplitN(entry, "=", 2); len(parts) == 2 {
			// - Chuỗi khớp URL
			pattern = strings.TrimSpace(parts[0])
			// - Đường dẫn file lưu kết quả
			target = strings.TrimSpace(parts[1])
		} else {
			// - Toàn bộ entry là pattern
			// - target giữ giá trị mặc định ""
			pattern = entry
		}

		// Lọc hợp lệ và tạo Rule
		if pattern != "" {
			// methods = nil: rule truyền từ CLI không lọc HTTP method (chấp nhận mọi method).
			// ignoreKeys = cfg.IgnoreKeys, defaultOutDir = cfg.OutputDir: kế thừa từ config chung.
			rules = append(rules, buildRule(pattern, target, nil, cfg.IgnoreKeys, cfg.OutputDir))
		}
	}

	// Ví dụ chạy từng bước:
	// Giả sử cfg = Config{OutputDir: "./output", IgnoreKeys: []string{"timestamp"}}
	// parseInlineRules(" auction-list = ./custom/auction.json , /api/v1/users , , =./orphan.json ", cfg)

	// Sau strings.Split(inline, ",") có 4 entry:

	// #  entry (sau TrimSpace)                     SplitN("=", 2)                                          Kết quả
	// 1  "auction-list = ./custom/auction.json"    pattern="auction-list", target="./custom/auction.json"  Thêm Rule (OutputPath: "custom/auction.json")
	// 2  "/api/v1/users"                           pattern="/api/v1/users", target=""                      Thêm Rule (tự sinh OutputPath: "output/api_v1_users.json")
	// 3  ""                                        (rỗng -> continue)                                      Bỏ qua
	// 4  "=./orphan.json"                          pattern="", target="./orphan.json"                      Bỏ qua (pattern rỗng)

	// + Kết quả trả về ([]Rule gồm 2 phần tử):
	// []Rule{
	//     {
	//         Pattern:    "auction-list",
	//         OutputPath: "custom/auction.json",
	//         Methods:    {},
	//         IgnoreKeys: {"timestamp": true},
	//     },
	//     {
	//         Pattern:    "/api/v1/users",
	//         OutputPath: "output/api_v1_users.json",
	//         Methods:    {},
	//         IgnoreKeys: {"timestamp": true},
	//     },
	// }
	return rules
}

// + Tạo sẵn một bộ lọc regex để tìm các ký tự không an toàn khi dùng làm tên file (khoảng trắng, /, ?, :, *...)
// VD: _api_users_page_1 => api_users_page_1.json
var unsafeFileChars = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// + Hàm buildRule nhận dữ liệu thô của một rule (do user viết trong rules.json hoặc cờ -watch) và chuẩn hoá thành struct Rule sạch sẽ, đầy đủ để chương trình dùng. Đây chính là hàm chuyển từ RuleConfigJSON sang Rule
func buildRule(pattern, outputPath string, methods, ignoreKeys []string, defaultOutDir string) Rule {
	// - Đoạn 1: xác định file đầu ra. User có chỉ định đường dẫn thì dùng luôn. Không chỉ định thì tự đặt tên từ pattern, qua 4 bước:
	// Bước		Code															Ví dụ với /api/users?page=1
	// 1		ReplaceAllString(pattern, "_")									_api_users_page_1
	// 2		Trim(..., "_") cắt dấu _ hai đầu								api_users_page_1
	// 3		Rỗng thì đặt tên dự phòng										(không cần)
	// 4		Chưa có đuôi thì thêm .json										api_users_page_1.json

	target := strings.TrimSpace(outputPath)
	if target == "" {
		safeName := strings.Trim(unsafeFileChars.ReplaceAllString(pattern, "_"), "_")

		// Bước 3: dùng khi nào? Pattern toàn ký tự lạ như "///" thì sau bước 2 thành chuỗi rỗng, nên cần tên dự phòng để khỏi tạo file không tên
		if safeName == "" {
			safeName = "api_response"
		}

		// Bước 4: filepath.Ext("api.v2") trả ".v2" (khác rỗng), nên pattern có dấu chấm sẽ không được thêm .json
		if filepath.Ext(safeName) == "" {
			safeName += ".json"
		}

		// Cuối cùng filepath.Join ghép với thư mục mặc định: output/api_users_page_1.json. Join tự xử lý dấu / thừa
		target = filepath.Join(defaultOutDir, safeName)
	}

	// make(map[string]bool, len(...)): Tạo map[string]bool làm Set

	// - Đoạn 2: Chuẩn hoá danh sách method
	methodMap := make(map[string]bool, len(methods))
	for _, m := range methods {
		if m = strings.ToUpper(strings.TrimSpace(m)); m != "" {
			methodMap[m] = true
		}
	}

	// - Đoạn 3: Chuẩn hoá ignoreKeys
	ignoreMap := make(map[string]bool, len(ignoreKeys))
	for _, k := range ignoreKeys {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			ignoreMap[k] = true
		}
	}

	// VD: user viết sơ sài, cẩu thả
	// buildRule(
	// 		"/api/users?page=1", 			// pattern
	// 		"",								// outputPath
	//		[]string{"get", " post "},		// methods: viết thường, thừa khoảng trắng
	//  	[]string{"TimeStamp", ""},      // ignoreKeys: có chữ hoa, có phần tử rỗng
	//  	"./output",						// defaultOutDir
	// )

	// Phần			Đầu vào					Qua xử lý												Kết quả
	// Tên file		/api/users?page=1		thay ký tự lạ bằng _ → cắt _ hai đầu → thêm .json		api_users_page_1.json
	// Đường dẫn							ghép với ./output → Clean								output/api_users_page_1.json
	// Methods		"get", " post "			trim + chữ hoa											{"GET": true, "POST": true}
	// IgnoreKeys	"TimeStamp", ""			trim + chữ thường, bỏ phần tử rỗng						{"timestamp": true}

	// + Rule thu được:
	// Rule{
	//     Pattern:    "/api/users?page=1",
	//     OutputPath: "output/api_users_page_1.json",
	//     Methods:    {"GET": true, "POST": true},
	//     IgnoreKeys: {"timestamp": true},
	// }

	return Rule{
		Pattern:    pattern,
		OutputPath: filepath.Clean(target),
		Methods:    methodMap,
		IgnoreKeys: ignoreMap,
	}
}

// + Hàm mergeRules gộp danh sách rule (ưu tiên CLI inline ghi đè file) và sắp xếp theo độ dài pattern giảm dần để pattern cụ thể hơn được kiểm tra trước
// - fileRules: danh sách rule đọc từ rules.json
// - inlineRules: danh sách rule truyền nhanh qua cờ -watch
// - Trả về: []Rule đã gộp, không trùng Pattern và đã sắp xếp

// Giả sử:
// fileRules:
// Pattern: "/api/users" → OutputPath: "out/file_users.json"
// Pattern: "/api/orders" → OutputPath: "out/orders.json"
// inlineRules:
// Pattern: "/api/users" → OutputPath: "out/cli_users.json" (trùng với file)
// Pattern: "/api/users/detail" → OutputPath: "out/detail.json"
// Pattern: "/api/assets" → OutputPath: "out/assets.json" (cùng độ dài 11 ký tự với "/api/orders")

// + Bước 1 — Đổ vào byPattern:
// - Đổ fileRules: có "/api/users" (file_users.json) và "/api/orders".
// - Đổ inlineRules:
// 		- "/api/users" bị ghi đè thành out/cli_users.json.
// 		- Thêm mới "/api/users/detail" và "/api/assets".
// Tổng cộng còn 4 rule (không còn trùng).

// + Bước 2 — Đổ ra slice merged:
// - Có 4 phần tử nhưng thứ tự lúc này là ngẫu nhiên.

// + Bước 3 — sort.Slice sắp xếp:
// Thứ tự kết quả	Pattern				    Độ dài		Lý do đứng vị trí này
// 1				"/api/users/detail"		17			Dài nhất → đứng đầu
// 2				"/api/assets"			11			Cùng dài 11 với "/api/orders", nhưng "a" < "o"
// 3				"/api/orders"			11			Cùng dài 11, đứng sau "/api/assets"
// 4				"/api/users"			10			Ngắn nhất → đứng cuối (giữ OutputPath: "out/cli_users.json" từ CLI)
func mergeRules(fileRules, inlineRules []Rule) []Rule {
	// - Bước 1: Gộp & khử trùng bằng map
	// - Tạo map lấy r.Pattern làm key, xin sẵn sức chứa tối đa để giảm số lần cấp phát lại bộ nhớ
	byPattern := make(map[string]Rule, len(fileRules)+len(inlineRules))

	// - Đổ fileRules vào trước, đổ inlineRules vào sau
	// - Pattern chỉ có ở 1 bên → giữ nguyên.
	// - Pattern trùng ở cả 2 bên → giá trị từ inlineRules ghi đè giá trị từ fileRules (CLI ưu tiên cao hơn file)
	for _, r := range fileRules {
		byPattern[r.Pattern] = r
	}

	for _, r := range inlineRules {
		byPattern[r.Pattern] = r
	}

	// - Bước 2: Chuyển từ map sang slice
	// - map trong Go không có thứ tự (mỗi lần duyệt ra một thứ tự ngẫu nhiên) và không sort được, nên phải đổ ra slice merged
	// - 0 là độ dài ban đầu (len = 0)
	// - len(byPattern) là sức chứa (cap), để vòng append không phải mở rộng mảng nhiều lần
	// - (Nếu quên số 0 mà viết make([]Rule, len(byPattern)) thì slice sẽ bị chèn sẵn N Rule rỗng ở đầu rồi mới append thêm vào cuối.)
	// - Thường dùng cho bài toán chuyển toàn bộ value của map thành slice (tương đương Object.values(obj) trong JS)
	// - Dùng khi bạn cần sort, trả về dạng danh sách []T, hoặc duyệt theo thứ tự cố định (vì map không có thứ tự)

	merged := make([]Rule, 0, len(byPattern))
	for _, r := range byPattern {
		merged = append(merged, r)
	}

	// - Hàm callback func(i, j int) bool trả true nghĩa là phần tử i đứng trước phần tử j
	// 1) Tiêu chí chính (độ dài giảm dần): len(i) > len(j) → pattern dài hơn (cụ thể hơn, vd "/api/users/detail") luôn đứng trước pattern ngắn hơn (vd "/api/users")
	// 2) Tiêu chí phụ (cùng độ dài → alphabet tăng dần A→Z): merged[i].Pattern < merged[j].Pattern → dùng để chốt thứ tự khi 2 pattern dài bằng nhau, đảm bảo kết quả luôn cố định (deterministic) qua mọi lần chạy dù bước 2 duyệt map theo thứ tự ngẫu nhiên
	sort.Slice(merged, func(i, j int) bool {
		if len(merged[i].Pattern) != len(merged[j].Pattern) {
			return len(merged[i].Pattern) > len(merged[j].Pattern)
		}
		return merged[i].Pattern < merged[j].Pattern
	})

	return merged
}

// + Hàm ensureCACert đảm bảo file chứng chỉ CA (ca.crt) tồn tại trên đĩa
// - Proxy muốn đọc được nội dung HTTPS thì phải "đóng giả" server, và trình duyệt chỉ chấp nhận nếu bạn tin tưởng chứng chỉ của proxy.
// - File ca.crt chính là chứng chỉ đó, bạn import vào trình duyệt/hệ điều hành một lần. Nếu không, mọi trang HTTPS sẽ báo lỗi chứng chỉ
func ensureCACert(caFile string) error {
	// - os.Stat hỏi hệ điều hành về file, trả 2 giá trị: thông tin file và error. Có 3 khả năng:
	// err									Ý nghĩa												Hàm làm gì
	// nil									File đã tồn tại										return nil, xong việc
	// lỗi "không tồn tại"					File chưa có										Không return, chạy tiếp xuống để tạo file
	// lỗi khác								Có chuyện lạ (không đủ quyền, đĩa hỏng...)			return err, báo lỗi
	if _, err := os.Stat(caFile); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}

	if err := writeFileAtomic(caFile, goproxy.CA_CERT); err != nil {
		return err
	}

	// %q in chuỗi kèm dấu nháy kép: "ca.crt", tiện để thấy rõ tên file có khoảng trắng hay không
	log.Printf("🔑 Đã tạo file chứng chỉ %q. Hãy import vào trình duyệt/Keychain để bắt HTTPS!", caFile)
	return nil
}

// + Hàm parseFlags đọc các tham số người dùng gõ trên dòng lệnh (-addr, -watch...), rồi gom chúng vào một struct Config để trả về
// Ví dụ: go run . -addr :9000 -ignore-keys "timestamp,requestId" -toast-cooldown 10s
// - Mỗi hàm flag.Xxx nhận 3 thứ: tên cờ, giá trị mặc định, mô tả
func parseFlags() Config {
	// - Các hàm flag.String(...) trả về *string (con trỏ), không phải string. Lý do: lúc gọi flag.String, chương trình chưa đọc dòng lệnh
	// - Nó chỉ "đăng ký" cờ và trả về một ô nhớ trống kèm giá trị mặc định. Mãi tới dòng flag.Parse() mới điền giá trị thật vào ô đó
	addr := flag.String("addr", "127.0.0.1:8888", "Địa chỉ và cổng lắng nghe của Proxy")
	//                   ^tên cờ ^giá trị mặc định ^mô tả (hiện khi gõ -h)
	rulesPath := flag.String("rules", "rules.json", "Đường dẫn tới file cấu hình rules JSON")
	watch := flag.String("watch", "", "Danh sách rule truyền động (VD: 'api/users=./out/u.json,api/orders')")
	outDir := flag.String("out-dir", "./output", "Thư mục lưu file mặc định khi không chỉ định đường dẫn")
	caFile := flag.String("ca-file", "ca.crt", "Đường dẫn xuất file chứng chỉ CA")
	ignore := flag.String("ignore-keys", "", "Các JSON key động cần bỏ qua khi so sánh, cách nhau bởi dấu phẩy (VD: 'timestamp,requestId')")
	maxBodyMB := flag.Int64("max-body-mb", 10, "Giới hạn kích thước response body tối đa (MB)")
	cooldown := flag.Duration("toast-cooldown", 3*time.Second, "Thời gian nghỉ tối thiểu giữa 2 lần bắn Toast cho cùng 1 API")
	stripCacheHeaders := flag.Bool("strip-cache", true, "Xóa If-None-Match/If-Modified-Since để tránh server trả về 304 rỗng")

	// - flag.Parse(): Dòng này mới thực sự đọc os.Args và điền giá trị. Mọi *addr, *watch... chỉ có giá trị đúng sau dòng này.
	// -  Nếu gõ sai kiểu (ví dụ -max-body-mb abc) hoặc cờ không tồn tại, flag.Parse tự in lỗi và thoát chương trình
	flag.Parse()

	if *maxBodyMB <= 0 {
		log.Fatal("-max-body-mb phải lớn hơn 0")
	}

	var ignoreKeys []string
	if strings.TrimSpace(*ignore) != "" {
		ignoreKeys = strings.Split(*ignore, ",")
	}

	return Config{
		Addr:              *addr,
		RulesPath:         *rulesPath,
		InlineRules:       *watch,
		OutputDir:         *outDir,
		CAFile:            *caFile,
		IgnoreKeys:        ignoreKeys,
		MaxBodyBytes:      (*maxBodyMB) * 1024 * 1024,
		ToastCooldown:     *cooldown,
		StripCacheHeaders: *stripCacheHeaders,
	}
}

func main() {
	// + Bước 1: Khởi tạo cấu hình & Watcher
	// - Đọc tham số CLI (parseFlags)
	cfg := parseFlags()

	// - log.Fatalf in log xong là thoát chương trình ngay lập tức, không chạy tiếp xuống dưới. log.Fatalf(...)  ==  log.Printf(...) + os.Exit(1)

	// Hàm								Làm gì						Sau khi gọi
	// log.Printf / log.Println			Chỉ in log					Chạy tiếp bình thường
	// log.Fatalf (Fatal = chí mạng)	In log + gọi os.Exit(1)		Dừng hẳn chương trình ngay (không chạy tiếp, cũng không chạy defer)

	// - Đảm bảo có file ca.crt (ensureCACert)
	if err := ensureCACert(cfg.CAFile); err != nil {
		log.Fatalf("❌ Không thể khởi tạo chứng chỉ CA (%s): %v", cfg.CAFile, err)
	}

	// - Khởi tạo Watcher kèm nạp rule lần đầu (NewWatcher)
	watcher, err := NewWatcher(cfg)
	if err != nil {
		log.Fatalf("❌ Khởi tạo Watcher thất bại: %v", err)
	}

	// + Bước 2: Lắp ráp Proxy (goproxy)
	proxy := goproxy.NewProxyHttpServer()

	// - Khi proxy.Verbose = true: mỗi khi trình duyệt tải 1 trang web (hàng chục/hàng trăm request ảnh, CSS, JS, API...), goproxy sẽ tự động xả hàng loạt dòng log nội bộ ra terminal
	// - Khi proxy.Verbose = false: tắt hết các dòng INFO đó → terminal sạch sẽ, chỉ hiện đúng các log quan trọng của tool ([ORIGIN], [OK], [DIFF!])
	proxy.Verbose = false

	// - Về cách gọi .OnRequest().Xxx(...)
	// - Có thể gọi nhiều lần: mỗi lần gọi proxy.OnRequest().DoFunc(...) là đăng ký thêm 1 middleware (chạy nối tiếp theo thứ tự đăng ký, giống app.use(...) trong Express, không ghi đè cái trước)
	// - Tại sao phải viết tách 2 dòng thay vì nối .HandleConnect(...).DoFunc(...)? Vì HandleConnect và DoFunc không trả về gì, nên không nối chuỗi tiếp được

	// - HandleConnect(goproxy.AlwaysMitm): Với mọi kết nối HTTPS (CONNECT), bật MITM (dùng ca.crt) để giải mã và đọc được URL/body bên trong
	proxy.OnRequest().HandleConnect(goproxy.AlwaysMitm)
	// - Gắn 2 hook chính: HandleRequest (sửa header trước khi đi ra server) và HandleResponse (đọc body, so sánh Diff, bắn Toast khi nhận về)
	proxy.OnRequest().DoFunc(watcher.HandleRequest)
	proxy.OnResponse().DoFunc(watcher.HandleResponse)

	// + Bước 3: Bọc vào http.Server
	// - Cho http.Server lắng nghe ở cfg.Addr (mặc định 127.0.0.1:8888) và chuyển toàn bộ request vào proxy
	// - ReadHeaderTimeout: 15s: ngắt các kết nối gửi header quá chậm/treo mãi (tránh giữ kết nối rác)
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           proxy,
		ReadHeaderTimeout: 15 * time.Second,
	}

	// + Bước 4: Chạy server nền & đứng chờ tín hiệu dừng
	// - signal.NotifyContext: tạo ctx tự động huỷ khi bạn bấm Ctrl+C (os.Interrupt) (hoạt động trên mọi hệ điều hành) hoặc OS gửi SIGTERM
	// - syscall.SIGTERM có tác dụng trên macOS/Linux (lệnh kill <pid>), còn trên Windows tuy không dùng tới nhưng Go vẫn compile bình thường, không lỗi gì
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// - defer stop(): Chống rò rỉ goroutine: signal.NotifyContext chạy 1 goroutine ngầm để nghe tín hiệu hệ điều hành; stop() giúp tắt goroutine đó và giải phóng tài nguyên
	defer stop()

	// - Ngay khi main() chạy tới dòng go func() { ... }() thì Go lập tức tạo goroutine mới và đưa vào chạy ngay (thường chỉ sau vài micro-giây). Cùng lúc đó, main() không chờ mà trượt thẳng xuống <-ctx.Done() đứng canh Ctrl+C
	// - Dùng go func() khi việc đó tốn thời gian (hoặc chạy mãi không dừng) và luồng hiện tại không cần chờ nó xong để làm bước tiếp theo
	go func() {
		// + Đoạn này bắt buộc phải bọc trong go func() { ... }() để tách ra 2 luồng chạy song song:
		// - Luồng phụ (go func): chạy srv.ListenAndServe() để nhận và xử lý traffic proxy
		// - Luồng chính (main): không bị kẹt, chạy thẳng xuống <-ctx.Done() để canh Ctrl+C → khi bạn bấm Ctrl+C, luồng chính gọi srv.Shutdown() để đóng luồng phụ an toàn rồi mới thoát

		// - Nếu gọi trực tiếp (KHÔNG có go func()) thì sẽ như sau:
		// - main() chạy tới srv.ListenAndServe() ──► ĐỨNG KẸT MÃI Ở ĐÂY!
		// - ✗ Không bao giờ chạy xuống <-ctx.Done()
		// - ✗ Không bao giờ chạy xuống srv.Shutdown()
		// - Tệ hơn nữa: vì dòng trên bạn đã dùng signal.NotifyContext (chặn hành vi tắt ngay của Ctrl+C), nên khi bấm Ctrl+C, không có ai chạy srv.Shutdown() → bấm Ctrl+C chương trình sẽ treo cứng, không tắt được luôn!

		log.Printf("🚀 API Watcher đang chạy tại http://%s (Theo dõi %d API rules)...", cfg.Addr, len(watcher.rules))
		// - Chạy srv.ListenAndServe() trong go func() (goroutine riêng) vì hàm này bị block vĩnh viễn cho tới khi server tắt
		// - !errors.Is(err, http.ErrServerClosed): khi ta chủ động tắt server bằng srv.Shutdown, ListenAndServe luôn trả về http.ErrServerClosed — bỏ qua lỗi này để không báo lỗi giả
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("❌ Lỗi khởi chạy HTTP Proxy Server: %v", err)
		}
	}()

	// - Đọc từ channel ctx.Done(): block main goroutine tại đây cho tới khi nhận tín hiệu dừng (Ctrl+C / SIGTERM)
	<-ctx.Done()
	log.Println("🛑 Đang dừng API Watcher an toàn...")

	// + Bước 5: Tắt server an toàn (Graceful Shutdown)
	// - Dùng context.Background() làm gốc (không dùng ctx ở bước 4, vì ctx đó đã bị huỷ lúc bấm Ctrl+C nên sẽ hết hạn ngay lập tức)
	// - Cho tối đa 5 giây để các request đang xử lý dở (như đang ghi file diff) hoàn thành gọn gàng trước khi thoát
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	// - Giải phóng bộ đếm timer 5s ngay nếu server tắt xong sớm (tránh giữ timer thừa)
	defer cancel()
	// - Ngừng nhận kết nối mới và đợi các request cũ chạy xong; nếu quá 5s vẫn chưa xong thì trả lỗi DeadlineExceeded
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("⚠️ Lỗi khi đóng server: %v", err)
	}
}
