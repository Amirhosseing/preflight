class Preflight < Formula
  desc "Runtime-aware configuration preflight for self-hosted security stacks"
  homepage "https://github.com/Amirhosseing/preflight"
  version "0.5.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.5.0/preflight_0.5.0_darwin_arm64"
      sha256 "19309386bec4a0085169407b2143108ef38ec503839d0995ba5df04e791a92a2"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.5.0/preflight_0.5.0_darwin_amd64"
      sha256 "f5c411ef472ca1641c5c75acb82c063180c78792c71a69f563e6b349ca867704"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.5.0/preflight_0.5.0_linux_arm64"
      sha256 "5a465a70f0f6f7da84612e049cf7ce110d8467da6041ab87aaec8d1aa7827097"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.5.0/preflight_0.5.0_linux_amd64"
      sha256 "6d80b1d3387c649a42a161a0b4be2e04b3590241609b17d145776b0cf95bd484"
    end
  end

  def install
    bin.install Dir["preflight_*"].first => "preflight"
  end

  test do
    assert_match "preflight 0.5.0", shell_output("#{bin}/preflight version")
  end
end
