package winbridge

import (
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/wgkeybot/windows/pkg/vless"
)

// Подписка VLESS (pkg/vless) на стороне Windows: что запрос подписки говорит
// об этом компьютере, зашифрованная копия последнего хорошего ответа и
// случайный идентификатор, если у Windows нет своего.

const (
	// vlessCopyFileName — последняя хорошая копия подписки под DPAPI: в ней
	// UUID и ключи серверов, маршруты профиля и запасной адрес панели.
	vlessCopyFileName = "xray_subscription.dpapi"
	// vlessDeviceIDFileName — случайный x-hwid, когда MachineGuid нет или он
	// ни о чём не говорит (vless.ChooseDeviceID): создаётся один раз, до
	// первого запроса, и дальше не меняется.
	vlessDeviceIDFileName = "xray_device_id.dpapi"
)

var vlessSubs struct {
	once sync.Once
	subs *vless.Subscriptions
}

// VLESSSubscriptions — подписка VLESS этого приложения: запрос как у Happ с
// заголовками этого компьютера и копия в папке приложения под DPAPI. Одна на
// процесс: её мьютекс не даёт фоновому обновлению и подключению одновременно
// решать, что новая копия возьмёт из прежней.
func VLESSSubscriptions() *vless.Subscriptions {
	vlessSubs.once.Do(func() {
		vlessSubs.subs = &vless.Subscriptions{
			Store:   dpapiFile{path: filepath.Join(DefaultConfigDir(), vlessCopyFileName)},
			Fetcher: &vless.Fetcher{Device: vlessDevice(), Logf: log.Printf},
			Logf:    log.Printf,
		}
	})
	return vlessSubs.subs
}

// vlessDevice — заголовки устройства для запроса подписки: x-hwid из
// MachineGuid (или сохранённый случайный), версия Windows и модель.
func vlessDevice() vless.Device {
	store := dpapiFile{path: filepath.Join(DefaultConfigDir(), vlessDeviceIDFileName)}
	choice := vless.ChooseDeviceID("", machineGUID(),
		func() string {
			b, err := store.Load()
			if err != nil {
				log.Printf("[VLESS] saved device id unreadable (%T) — a new one is made", err)
				return ""
			}
			return strings.TrimSpace(string(b))
		},
		vless.NewRandomDeviceID)
	if choice.StoreRandom {
		// До первого запроса: иначе после сбоя между ними панель увидела бы
		// два разных устройства и заняла бы под них два места.
		if err := store.Save([]byte(choice.ID)); err != nil {
			log.Printf("[VLESS] device id not saved (%v): this run asks with an id the next one will not have", err)
		} else {
			log.Printf("[VLESS] MachineGuid unusable: a random device id is made and saved")
		}
	}
	return vless.Device{ID: choice.ID, OSVersion: windowsVersion(), Model: computerModel()}
}

// machineGUID — MachineGuid из HKLM\SOFTWARE\Microsoft\Cryptography, "" без
// него. 64-битное представление реестра и в 32-битной сборке: под WOW64 она
// иначе читала бы ветку Wow6432Node, где этого значения нет.
func machineGUID() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`,
		registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return ""
	}
	return v
}

// windowsVersion — версия Windows для x-ver-os: «10.0.26100». RtlGetVersion,
// а не GetVersionEx: та без манифеста совместимости отвечает 6.2.
func windowsVersion() string {
	v := windows.RtlGetVersion()
	if v == nil || v.MajorVersion == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
}

// computerModel — модель компьютера для x-device-model, как её записала
// прошивка (SMBIOS, SystemProductName), "" без неё или вместо заглушки
// производителя.
func computerModel() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`,
		registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue("SystemProductName")
	if err != nil {
		return ""
	}
	return vless.UsableModel(v)
}

// Protocol — способ подключения: через релеи VK («Белые списки») или по
// VLESS (Android ProtocolChoice, VlessRules).
type Protocol string

const (
	// ProtocolDefault — ничего не выбрано: VLESS, когда есть подписка.
	ProtocolDefault Protocol = ""
	// ProtocolWhitelists — через релеи VK: работает под белыми списками.
	ProtocolWhitelists Protocol = "whitelists"
	// ProtocolVLESS — по VLESS через Xray.
	ProtocolVLESS Protocol = "vless"
)

func (p Protocol) valid() bool {
	return p == ProtocolDefault || p == ProtocolWhitelists || p == ProtocolVLESS
}

// ProtocolInEffect — способ, которым пойдёт следующее подключение: VLESS,
// если есть подписка и не выбраны «Белые списки»; иначе через релеи.
//
// Без DPAPI: по тому, лежит ли адрес в настройках (VLESSOffered), — трей
// спрашивает это на каждом обновлении меню и окна. Адрес, который не
// расшифруется, подключение всё равно проведёт через релеи (VLESSPlanOf).
func (s AppSettings) ProtocolInEffect() Protocol {
	if s.Protocol != ProtocolWhitelists && s.VLESSOffered() {
		return ProtocolVLESS
	}
	return ProtocolWhitelists
}

// VLESSOffered — у пользователя есть подписка VLESS (адрес лежит в
// настройках): способ подключения можно выбирать. Без DPAPI.
func (s AppSettings) VLESSOffered() bool { return s.VLESSSubscription != "" }

// VLESSPlanOf — план подключения по VLESS из настроек, nil — подключение
// идёт через релеи (ProtocolInEffect).
func VLESSPlanOf(s AppSettings) *VLESSPlan {
	if s.Protocol == ProtocolWhitelists {
		return nil
	}
	url := s.VLESSSubscriptionURL()
	if url == "" {
		return nil
	}
	return &VLESSPlan{SubscriptionURL: url, Server: s.VLESSServer}
}

// VLESSSubscriptionURL — адрес подписки VLESS из настроек, "" без него. Не
// расшифровался (профиль перенесён на другую машину) — считается
// отсутствующим до следующего ответа API.
func (s AppSettings) VLESSSubscriptionURL() string {
	if s.VLESSSubscription == "" {
		return ""
	}
	text, err := openSecret(s.VLESSSubscription)
	if err != nil {
		log.Printf("[VLESS] saved subscription address unreadable (%v) — treated as absent", err)
		return ""
	}
	return text
}

// SetVLESSSubscriptionURL сохраняет адрес подписки VLESS под DPAPI, "" его
// забывает; на диск настройки пишет вызывающий (SaveSettings). Каждый ответ
// API говорит о нём заново: ответ без него адрес убирает (Android
// AuthStore.saveSubscriptionUrl). Возвращает, изменился ли адрес. Не
// зашифровался — адрес забывается: открытым текстом он не пишется (его путь
// называет пользователя).
func (s *AppSettings) SetVLESSSubscriptionURL(url string) bool {
	url = strings.TrimSpace(url)
	if url == s.VLESSSubscriptionURL() {
		return false
	}
	if url == "" {
		s.VLESSSubscription = ""
		return true
	}
	blob, err := sealSecret(url)
	if err != nil {
		log.Printf("[VLESS] subscription address not saved: %v", err)
		changed := s.VLESSSubscription != ""
		s.VLESSSubscription = ""
		return changed
	}
	s.VLESSSubscription = blob
	return true
}
