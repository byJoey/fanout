package main

import "testing"

// withSettingsFile 把设置落盘路径指到临时目录，返回该目录。
func withSettingsFile(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	prevCur, prevPath := webSettingsCur, webSettingsPath
	t.Cleanup(func() { webSettingsCur, webSettingsPath = prevCur, prevPath })
	if _, err := loadWebSettings(dir, 8899, false); err != nil {
		t.Fatalf("加载设置失败: %v", err)
	}
	return dir
}

func TestSetHostFromURLPersists(t *testing.T) {
	dir := withSettingsFile(t)

	if err := setHostFromURL(true); err != nil {
		t.Fatalf("setHostFromURL(true) 失败: %v", err)
	}
	if !hostFromURL() {
		t.Fatal("设成 true 之后读回来应该是 true")
	}

	s, err := loadWebSettings(dir, 8899, false)
	if err != nil {
		t.Fatalf("重新加载设置失败: %v", err)
	}
	if s.HostFromURL == nil || !*s.HostFromURL {
		t.Fatal("host_from_url 没有落盘")
	}

	if err := setHostFromURL(false); err != nil {
		t.Fatalf("setHostFromURL(false) 失败: %v", err)
	}
	s, err = loadWebSettings(dir, 8899, false)
	if err != nil {
		t.Fatalf("重新加载设置失败: %v", err)
	}
	if s.HostFromURL == nil || *s.HostFromURL {
		t.Fatal("关掉之后必须落盘成 false，而不是退回没配过")
	}
}
