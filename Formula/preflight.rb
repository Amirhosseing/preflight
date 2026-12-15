class Preflight < Formula
  desc "Runtime-aware configuration preflight for self-hosted security stacks"
  homepage "https://github.com/Amirhosseing/preflight"
  version "0.3.3"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.3.3/preflight_0.3.3_darwin_arm64"
      sha256 "01f3a3c46dc4602f39952db3251c6199a101d912877a093de9a05f05a0b117ed"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.3.3/preflight_0.3.3_darwin_amd64"
      sha256 "9bf6e34b6fa846656313709b7dc3e2aed41218efaaa83b5f39c3d526f11046da"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.3.3/preflight_0.3.3_linux_arm64"
      sha256 "72789fd6a8b39bd1ef2329c0ed5f3b101d186f8b37dd760f6e4aa66b61c4a450"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.3.3/preflight_0.3.3_linux_amd64"
      sha256 "e33b60ba29455349b784e9b22827c5e9ac2139f039dad7c2f615e3f684021436"
    end
  end

  def install
    bin.install Dir["preflight_0.3.3_*"].first => "preflight"
  end

  test do
    assert_match "preflight 0.3.3", shell_output("#{bin}/preflight version")
  end
end
