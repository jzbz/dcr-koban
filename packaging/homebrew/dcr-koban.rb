cask "dcr-koban" do
  version "0.1.0"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/jzbz/dcr-koban/releases/download/v#{version}/dcr-koban-v#{version}-macos-universal.zip"
  name "Decred Koban"
  desc "Pure-Rust Decred desktop wallet with SPV, StakeShuffle, staking, and built-in Tor"
  homepage "https://koban.dcr.pw/"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :monterey"

  app "Decred Koban.app"

  zap trash: [
    "~/Library/Application Support/dcr-koban",
    "~/Library/Caches/dcr-koban",
    "~/Library/Saved Application State/pw.dcr.Koban.savedState",
  ]
end
