class Preflight < Formula
  desc "Runtime-aware configuration preflight for self-hosted security stacks"
  homepage "https://github.com/Amirhosseing/preflight"
  version "0.5.2"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.5.2/preflight_0.5.2_darwin_arm64"
      sha256 "228ede629331615e3d2a9fed3eeb39cca28cd7eb380d456a014f28c924ff051c"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.5.2/preflight_0.5.2_darwin_amd64"
      sha256 "3451b50dc4fe282703b2a246324fcf399c5f348ccd1179eda34c638b0278e07e"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.5.2/preflight_0.5.2_linux_arm64"
      sha256 "bd02c1d329227e7f79c9c4199ebbb06a67bcf52ec8dbf7d6784e94e35afcd57d"
    else
      url "https://github.com/Amirhosseing/preflight/releases/download/v0.5.2/preflight_0.5.2_linux_amd64"
      sha256 "52ba1cf4ff5edfcd113a29eddba9e230a1bcd4b2844e2155d5a3004b7c7e86f2"
    end
  end

  def install
    bin.install Dir["preflight_*"].first => "preflight"
  end

  test do
    assert_match "preflight 0.5.2", shell_output("#{bin}/preflight version")
  end
end
