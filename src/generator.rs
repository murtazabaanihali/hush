use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::Rng;

use crate::config::GeneratorConfig;
use crate::error::{HushError, Result};

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPER_NO_AMBIG: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const LOWER_NO_AMBIG: &str = "abcdefghijkmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
const DIGITS_NO_AMBIG: &str = "23456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{}|;:,.<>?/~";
const SYMBOLS_NO_AMBIG: &str = "!@#$%^&*()-_=+[]{},.<>?";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strength {
    VeryWeak,
    Weak,
    Fair,
    Strong,
    Excellent,
}

impl Strength {
    pub fn label(&self) -> &'static str {
        match self {
            Strength::VeryWeak => "Very Weak",
            Strength::Weak => "Weak",
            Strength::Fair => "Fair",
            Strength::Strong => "Strong",
            Strength::Excellent => "Excellent",
        }
    }
}

/// Generates a random password honoring `cfg` and guaranteeing at least one character
/// from each enabled character class when length permits.
pub fn generate_password(cfg: &GeneratorConfig) -> Result<String> {
    if cfg.length < 4 {
        return Err(HushError::InvalidInput(
            "Password length must be at least 4".into(),
        ));
    }
    let mut pools: Vec<&str> = Vec::new();
    if cfg.uppercase {
        pools.push(if cfg.avoid_ambiguous {
            UPPER_NO_AMBIG
        } else {
            UPPER
        });
    }
    if cfg.lowercase {
        pools.push(if cfg.avoid_ambiguous {
            LOWER_NO_AMBIG
        } else {
            LOWER
        });
    }
    if cfg.digits {
        pools.push(if cfg.avoid_ambiguous {
            DIGITS_NO_AMBIG
        } else {
            DIGITS
        });
    }
    if cfg.symbols {
        pools.push(if cfg.avoid_ambiguous {
            SYMBOLS_NO_AMBIG
        } else {
            SYMBOLS
        });
    }
    if pools.is_empty() {
        return Err(HushError::InvalidInput(
            "Enable at least one character class (uppercase, lowercase, digits, symbols)".into(),
        ));
    }

    let mut combined: Vec<char> = pools.iter().flat_map(|p| p.chars()).collect();
    combined.sort_unstable();
    combined.dedup();

    let mut chars: Vec<char> = Vec::with_capacity(cfg.length);
    let mut rng = OsRng;

    // Guarantee at least one character from each enabled class
    for pool in &pools {
        if chars.len() >= cfg.length {
            break;
        }
        let pool_chars: Vec<char> = pool.chars().collect();
        let idx = rng.gen_range(0..pool_chars.len());
        chars.push(pool_chars[idx]);
    }

    while chars.len() < cfg.length {
        let idx = rng.gen_range(0..combined.len());
        chars.push(combined[idx]);
    }

    chars.shuffle(&mut rng);
    Ok(chars.into_iter().collect())
}

/// Generates a memorable diceware-style passphrase using a curated embedded wordlist.
pub fn generate_passphrase(words: usize, separator: &str) -> Result<String> {
    if words < 3 {
        return Err(HushError::InvalidInput(
            "Passphrase must have at least 3 words".into(),
        ));
    }
    let mut rng = OsRng;
    let mut chosen = Vec::with_capacity(words);
    for _ in 0..words {
        let idx = rng.gen_range(0..WORDLIST.len());
        chosen.push(WORDLIST[idx]);
    }
    Ok(chosen.join(separator))
}

/// Estimates password entropy in bits using character-pool estimation with penalties
/// for repetition, common weak patterns, and short lengths.
pub fn estimate_entropy_bits(password: &str) -> f64 {
    if password.is_empty() {
        return 0.0;
    }

    // Check if it looks like a multi-word passphrase separated by non-alphanumerics
    let word_parts: Vec<&str> = password
        .split(['-', '_', ' ', '.'])
        .filter(|s| s.len() >= 3 && s.chars().all(|c| c.is_ascii_alphabetic()))
        .collect();
    if word_parts.len() >= 4 {
        // Conservative ~9 bits per word (matches our 512-word list and common wordlists)
        let unique_words = {
            let mut v = word_parts.clone();
            v.sort_unstable();
            v.dedup();
            v.len()
        };
        let entropy = (unique_words as f64) * 9.0;
        return entropy;
    }

    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut has_unicode = false;

    for c in password.chars() {
        if c.is_ascii_lowercase() {
            has_lower = true;
        } else if c.is_ascii_uppercase() {
            has_upper = true;
        } else if c.is_ascii_digit() {
            has_digit = true;
        } else if c.is_ascii() {
            has_symbol = true;
        } else {
            has_unicode = true;
        }
    }

    let mut pool = 0u32;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol {
        pool += 32;
    }
    if has_unicode {
        pool += 64;
    }
    if pool == 0 {
        return 0.0;
    }

    let len = password.chars().count();
    let mut unique_chars: Vec<char> = password.chars().collect();
    unique_chars.sort_unstable();
    unique_chars.dedup();

    // Base entropy
    let mut entropy = (len as f64) * (pool as f64).log2();

    // Penalty for very low character diversity (e.g. "aaaaaaaa")
    let diversity = unique_chars.len() as f64 / len as f64;
    if diversity < 0.6 {
        entropy *= diversity / 0.6;
    }

    // Penalty for sequential runs (e.g. "1234", "abcd")
    let seq_runs = count_sequential_chars(password);
    if seq_runs >= 3 {
        entropy -= (seq_runs as f64) * 3.0;
    }

    // Penalty for well-known weak substrings
    if contains_common_pattern(password) {
        entropy = (entropy * 0.45).min(32.0);
    }

    entropy.max(0.0)
}

pub fn strength_for_entropy(entropy_bits: f64) -> Strength {
    if entropy_bits < 28.0 {
        Strength::VeryWeak
    } else if entropy_bits < 45.0 {
        Strength::Weak
    } else if entropy_bits < 60.0 {
        Strength::Fair
    } else if entropy_bits < 80.0 {
        Strength::Strong
    } else {
        Strength::Excellent
    }
}

pub fn contains_common_pattern(password: &str) -> bool {
    let lower = password.to_lowercase();
    const PATTERNS: &[&str] = &[
        "password",
        "passwd",
        "123456",
        "12345",
        "qwerty",
        "asdfgh",
        "zxcvbn",
        "letmein",
        "welcome",
        "monkey",
        "dragon",
        "master",
        "admin",
        "root",
        "iloveyou",
        "trustno1",
        "sunshine",
        "princess",
        "football",
        "baseball",
        "shadow",
        "superman",
        "starwars",
        "passw0rd",
        "p@ssword",
        "p@ssw0rd",
        "changeme",
        "default",
        "secret",
        "test123",
        "qwerty123",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

fn count_sequential_chars(s: &str) -> usize {
    let bytes: Vec<u8> = s.to_ascii_lowercase().bytes().collect();
    if bytes.len() < 3 {
        return 0;
    }
    let mut seq = 0usize;
    for w in bytes.windows(2) {
        let diff = w[1] as i16 - w[0] as i16;
        if diff == 1 || diff == -1 {
            seq += 1;
        }
    }
    seq
}

/// Curated 512-word list (9 bits of entropy per word) — concise, unambiguous, easy to type.
const WORDLIST: &[&str] = &[
    "able", "acid", "acorn", "acre", "active", "adobe", "aerial", "afield", "agate", "agile",
    "ahead", "alder", "alert", "alibi", "alley", "alloy", "almond", "aloft", "alpha", "amber",
    "amble", "amend", "ample", "anchor", "angle", "ankle", "anthem", "anvil", "apart", "apron",
    "arbor", "arcade", "arch", "ardor", "arena", "argon", "armor", "aroma", "arrow", "ashen",
    "aspen", "asset", "atlas", "attic", "audio", "auger", "aura", "autumn", "avalon", "avian",
    "avert", "awning", "axis", "azure", "badge", "bagel", "bakery", "ballet", "bamboo", "banjo",
    "banner", "barley", "barrel", "basalt", "basin", "basket", "beacon", "beaver", "beech",
    "belfry", "bellow", "berry", "bevel", "birch", "bison", "blank", "blaze", "bleak", "blend",
    "blink", "bliss", "block", "bloom", "bluff", "board", "bobby", "bogus", "bonus", "boost",
    "border", "botany", "bough", "bounce", "bounty", "bower", "bravo", "breeze", "briar", "brick",
    "bridge", "bright", "brine", "brisk", "bronze", "brook", "browse", "bubble", "bucket",
    "budget", "buffet", "bugle", "bulb", "bundle", "bunker", "buoy", "burrow", "butter", "button",
    "bypass", "cabin", "cable", "cactus", "caddy", "cadet", "calico", "calm", "camel", "cameo",
    "campus", "canal", "canary", "candle", "candy", "canyon", "capri", "carbon", "cargo", "carob",
    "carpet", "carve", "cashew", "castle", "casual", "catch", "cater", "cavern", "cedar", "cellar",
    "celtic", "cement", "census", "center", "chalk", "chance", "chapel", "charm", "chart", "chasm",
    "cheap", "cheek", "cheer", "cherry", "chess", "chest", "chime", "chisel", "choice", "chord",
    "chrome", "chunk", "cider", "cinder", "cinema", "cipher", "circle", "citron", "civic", "clamp",
    "clasp", "clean", "clear", "cleft", "clerk", "clever", "cliff", "climb", "cloak", "clock",
    "clone", "cloud", "clover", "clump", "coach", "coast", "cobalt", "cobra", "cocoa", "coffee",
    "collar", "colony", "column", "comet", "comic", "comma", "condor", "copper", "coral", "cord",
    "cornet", "cosmic", "cotton", "cougar", "county", "course", "covert", "coyote", "cradle",
    "craft", "crane", "crater", "creek", "crest", "cricket", "crisp", "crocus", "cross", "crown",
    "crumb", "crust", "crypt", "cubic", "cuddle", "culvert", "cupola", "curfew", "curlew",
    "custom", "cycle", "cypress", "dagger", "daisy", "dancer", "daring", "dart", "dash", "dawn",
    "dealer", "decade", "decoy", "delta", "deluge", "denim", "depot", "depth", "derby", "desert",
    "detail", "diadem", "dial", "diesel", "digest", "dimple", "diner", "dingo", "direct", "diver",
    "dizzy", "dock", "domain", "domino", "donate", "donut", "dorsal", "double", "dove", "draft",
    "dragon", "drape", "drawer", "dream", "drift", "drill", "driver", "drone", "drove", "druid",
    "dryer", "duel", "duffel", "dunes", "duvet", "eagle", "earthy", "easel", "ebony", "echo",
    "eclipse", "eddy", "eden", "edict", "editor", "effort", "egret", "elbow", "elder", "ember",
    "emblem", "emery", "empire", "enable", "encore", "energy", "engine", "enrich", "ensign",
    "entry", "envoy", "epoch", "equal", "equity", "ermine", "errand", "escape", "estate", "etch",
    "ethics", "evolve", "exact", "exile", "expand", "expert", "export", "fable", "facet", "factor",
    "falcon", "fallow", "fathom", "fawn", "fedora", "feline", "fennel", "ferret", "ferry", "fest",
    "fiber", "field", "fiesta", "figure", "fillet", "filter", "finch", "fjord", "flagon", "flake",
    "flame", "flank", "flare", "flask", "fleece", "flick", "flint", "flora", "floss", "flower",
    "fluke", "flute", "focus", "foggy", "folder", "folio", "fondue", "forage", "forest", "forge",
    "formal", "fort", "forum", "fossil", "foster", "fountain", "frame", "frank", "fresh", "fringe",
    "frond", "frost", "froth", "frugal", "fruit", "funnel", "furrow", "future", "gable", "gadget",
    "galaxy", "galley", "gambit", "garden", "garlic", "garnet", "garret", "gavel", "gazelle",
    "gecko", "gem", "gender", "genius", "gentle", "geyser", "giant", "giddy", "ginger", "glade",
    "glance", "glaze", "gleam", "glide", "globe", "gloss", "glove", "glint", "goblet", "golden",
    "gopher", "gorge", "gospel", "gourd", "grace", "grain", "granite", "grape", "graph", "gravel",
    "green", "grid", "griffin", "grill", "grove", "grudge", "guard", "guava", "guest", "guide",
    "guild", "guitar", "gulch", "gusto", "habitat", "halide", "hamlet", "handle", "hanger",
    "harbor", "harvest", "haven", "hawk", "hazel", "hearth", "heather", "hedge", "helium",
    "helmet", "hemlock", "herald", "heron", "hidden", "hiker", "hill", "hinge", "hiss", "hollow",
    "holly", "honey", "honest", "horizon", "hornet", "hostel", "hover", "huddle", "humble",
    "humor", "hunter", "hurdle", "husky", "hybrid", "hydra", "hymn", "icicle", "icon", "ideal",
    "igloo", "ignite", "image", "impact", "import", "impulse", "incense", "index", "indigo",
    "induct", "infant", "ingot", "inlet", "inroad", "insect", "inside", "intent", "invert",
    "iodine", "iris", "irony", "island", "ivory", "jacket", "jaguar", "jasper", "jaunt", "jelly",
    "jester", "jetty", "jigsaw", "jockey", "jolt", "jovial", "juggle", "jumper", "jungle",
    "junior", "juniper", "juror", "karate", "kayak", "keeper", "kelp", "kennel", "kernel",
    "kettle", "khaki", "kidney", "kimono", "kindle", "kindly", "kiosk", "kitten", "kiwi", "knack",
    "knight", "knot", "koala", "kudos", "label", "ladder", "ladle", "lagoon", "lancer", "lantern",
    "larch", "largo", "lariat", "lark", "laser", "lasso", "latch", "lathe", "laurel", "lavish",
    "layer", "leader", "ledger", "legacy", "legend", "lemon", "lemur", "lentil", "level", "lever",
    "lichen", "lilac", "limber", "linen", "linnet", "liquid", "lizard", "llama", "lobby", "locket",
    "locust", "lodge", "loft", "logic", "looper", "loquat", "lotus", "lounge", "loyal", "lucid",
    "lumber", "lunar", "lunge", "lupine", "luster", "lyric", "magma", "magnet", "magpie", "mallet",
    "mammal", "mango", "manner", "mantle", "maple", "marble", "margin", "marina", "market",
    "marlin", "marsh", "marten", "mascot", "mason", "matrix", "meadow", "medal", "melody", "melon",
    "memoir", "mentor", "mercy", "merge", "merit", "mesa", "metal", "meteor", "method", "metric",
    "micro", "midget", "mighty", "mildly", "millet", "mimic", "mineral", "minnow", "mirth",
    "mirror", "mitten", "mobile", "mocha", "model", "modern", "modest", "module", "mohair",
    "molar", "monarch", "money", "monk", "morse", "mortar", "mosaic", "mossy", "motel", "motif",
    "motion", "motto", "mound", "mount", "mouse", "muffin", "mullet", "mural", "museum", "music",
    "musk", "mustang", "mutton", "myrtle", "mystic", "nachos", "napkin", "narrow", "native",
    "nature", "nautical", "nebula", "nectar", "needle", "nephew", "nerve", "nestle", "nettle",
    "neural", "newt", "nickel", "nifty", "nimble", "nimbus", "noble", "nodule", "nomad", "noodle",
    "nordic", "normal", "north", "notch", "notice", "novel", "nozzle", "nugget", "number",
    "nutmeg", "nylon", "oasis", "oatmeal", "object", "oblong", "ocean", "ocelot", "octave",
    "oddity", "offset", "olive", "omega", "onion", "onset", "opal", "opera", "optics", "option",
    "oracle", "orange", "orbit", "orchid", "order", "organ", "origin", "oriole", "ornate",
    "osprey", "otter", "ounce", "outfit", "outlet", "outpost", "oval", "ovoid", "owner", "oxbow",
    "oxford", "oxygen", "oyster", "ozone", "packet", "paddle", "pagoda", "palace", "pallet",
    "palmer", "panda", "panel", "panther", "pantry", "papaya", "paper", "parade", "parcel",
    "parish", "parka", "parlor", "parrot", "parser", "pastel", "patch", "pathos", "patrol",
    "patron", "pause", "paving", "pebble", "pecan", "pedal", "pellet", "pencil", "pepper", "perch",
    "permit", "petal", "pewter", "phased", "phoenix", "photo", "phrase", "piano", "picnic",
    "pigeon", "pillar", "pilot", "pine", "pinion", "piper", "piston", "pixel", "pivot", "placid",
    "plaid", "planet", "plank", "plasma", "plaza", "pledge", "plenty", "plover", "plume", "plunge",
    "plural", "pluto", "pocket", "pod", "poetic", "point", "polar", "policy", "pollen", "polka",
    "pomelo", "poncho", "ponder", "poplar", "porch", "portal", "porter", "possum", "poster",
    "potion", "pounce", "powder", "praise", "prance", "praxis", "preset", "price", "pride",
    "prism", "prize", "probe", "profit", "prompt", "proof", "proper", "proton", "proven", "prune",
    "psalm", "pueblo", "puffin", "pulleys", "pulley", "pulpit", "pulse", "puma", "pumpkin",
    "punch", "pupil", "puppet", "pure", "purple", "purse", "puzzle", "pylon", "python", "quail",
    "quake", "quarry", "quart", "quartz", "quench", "quest", "quibble", "quick", "quiet", "quill",
    "quilt", "quince", "quiver", "quota", "quote", "rabbit", "rabid", "racer", "radar", "radial",
    "radish", "radius", "raffle", "rafter", "ragtime", "rail", "rain", "raisin", "rally", "ramble",
    "ramen", "ranch", "ranger", "rapid", "raptor", "rascal", "rather", "ratio", "rattle", "raven",
    "ravine", "razor", "reach", "react", "realm", "reaper", "reason", "rebel", "recall", "recipe",
    "record", "redeem", "redwood", "reed", "reef", "refine", "reflex", "refuge", "regal", "region",
    "relay", "relic", "remedy", "remote", "render", "renew", "renown", "rental", "repeat",
    "rescue", "resort", "result", "retail", "retain", "retina", "return", "reveal", "revel",
    "review", "rhythm", "ribbon", "riddle", "ridge", "riffle", "ripple", "risen", "ritual",
    "river", "rivet", "roam", "robin", "robot", "robust", "rocket", "rodeo", "roller", "roman",
    "rookie", "rooster", "rose", "roster", "rotate", "rotor", "rough", "round", "router", "rover",
    "rowing", "royal", "rubber", "rubble", "rubric", "rudder", "rugged", "ruler", "rumble",
    "runner", "runway", "rural", "russet", "rustic", "sable", "saddle", "safari", "saffron",
    "sailing", "saint", "salad", "salmon", "salon", "salute", "sample", "sandal", "sanity",
    "satin", "satire", "saturn", "saucer", "savory", "scale", "scamp", "scarf", "scenic",
    "scepter", "scheme", "school", "scope", "score", "scout", "scrap", "scroll", "scrub", "scuba",
    "sculpt", "season", "sector", "secure", "sedan", "seeder", "select", "senate", "sensor",
    "sentry", "sequel", "serene", "series", "sermon", "server", "sesame", "settle", "shadow",
    "shale", "shanty", "shard", "shark", "shawl", "sheaf", "sheen", "shelf", "shell", "shelter",
    "shield", "shift", "shimmer", "shingle", "shire", "shock", "shore", "short", "shovel", "shrew",
    "shrub", "shrug", "sienna", "siesta", "signal", "signet", "silent", "silica", "silk", "silver",
    "simple", "singer", "single", "sip", "siren", "sketch", "skiff", "skill", "skunk", "slate",
    "sled", "sleek", "sleet", "slice", "slick", "slide", "sloop", "slope", "sloth", "slumber",
    "smart", "smile", "smith", "smoke", "snack", "snail", "snare", "snarl", "sneak", "snort",
    "snout", "snowy", "sober", "soccer", "socket", "sodium", "soften", "solace", "solar", "solder",
    "solid", "solo", "solver", "sonar", "sonnet", "soothe", "sorrel", "sound", "source", "south",
    "spacer", "spade", "spark", "sparrow", "spasm", "spawn", "speck", "speech", "speed", "spell",
    "sphere", "spice", "spider", "spike", "spindle", "spiral", "spire", "spirit", "splash",
    "splice", "splint", "spoke", "sponge", "spool", "spoon", "spore", "sport", "spout", "sprig",
    "spring", "sprint", "sprite", "sprout", "spruce", "spud", "spur", "squad", "square", "squash",
    "squid", "stable", "stack", "staff", "stage", "stairs", "stalk", "stamp", "stance", "staple",
    "stare", "starry", "static", "statue", "status", "steady", "steam", "steel", "steep",
    "stellar", "stem", "steppe", "stereo", "stick", "stiff", "stilt", "sting", "stock", "stoic",
    "stomp", "stone", "stoop", "stork", "storm", "story", "stove", "strand", "strap", "straw",
    "stream", "street", "stride", "strife", "string", "strip", "stroll", "strong", "strut",
    "studio", "stump", "stunt", "style", "subtle", "subway", "sugar", "suite", "sultry", "sumac",
    "summit", "sunlit", "sunset", "super", "supple", "supply", "surge", "survey", "suture",
    "swamp", "swank", "swarm", "swirl", "switch", "swivel", "sword", "symbol", "syntax", "syrup",
    "system", "tablet", "tackle", "tact", "taffy", "tailor", "talent", "tallow", "talon", "tamper",
    "tandem", "tango", "taper", "target", "tarmac", "tarot", "tartan", "tassel", "tawny", "teapot",
    "tease", "tempo", "tender", "tennis", "tenor", "tense", "tensor", "terrace", "tether",
    "thatch", "thaw", "theme", "theory", "thicket", "thimble", "third", "thistle", "thorn",
    "thread", "thrift", "thrive", "throne", "thrush", "thumb", "thump", "thyme", "tiara", "ticket",
    "tidal", "tidbit", "tier", "tiger", "tiller", "timber", "timid", "tinder", "tinsel", "tiptoe",
    "tissue", "titan", "toast", "toggle", "token", "tomato", "tonal", "tongs", "tonic", "topaz",
    "topic", "torch", "torte", "totem", "toucan", "touch", "towel", "tower", "trace", "track",
    "trade", "trail", "train", "trait", "trance", "travel", "tray", "tread", "treat", "treble",
    "trellis", "tremor", "trench", "trend", "tribal", "trick", "trident", "trifle", "trill",
    "trinket", "trio", "tripod", "trivet", "trolley", "trophy", "tropic", "trout", "truce",
    "truck", "truffle", "trunk", "trust", "truth", "tulip", "tumble", "tundra", "tunnel", "turban",
    "turkey", "turnip", "turret", "turtle", "tusk", "tutor", "tweed", "twigs", "twine", "twirl",
    "twist", "tycoon", "typing", "udder", "ulcer", "ultra", "umber", "umbra", "umpire", "unarm",
    "unbend", "unbolt", "uncle", "under", "unfold", "unify", "union", "unique", "unison", "unity",
    "unload", "unlock", "unpack", "unroll", "unseen", "untidy", "unwrap", "upbeat", "update",
    "uphill", "upland", "uplift", "upper", "upright", "uproar", "upset", "upside", "uptake",
    "uptown", "upward", "urban", "urchin", "urgent", "usage", "usher", "utensil", "utopia",
    "vacant", "valley", "valor", "value", "valve", "vanish", "vanity", "vapor", "varied", "vault",
    "vector", "velvet", "vendor", "veneer", "venue", "verge", "verify", "vermil", "verse",
    "vertex", "verve", "vessel", "vestry", "vetch", "viaduct", "vibrant", "vicar", "victor",
    "video", "vigil", "vigor", "villa", "violet", "violin", "viper", "virgo", "virtue", "visor",
    "vista", "visual", "vital", "vivid", "vixen", "vocal", "vogue", "voice", "volley", "volume",
    "vortex", "voter", "vouch", "voyage", "wacky", "wader", "wafer", "waffle", "wagon", "waist",
    "walker", "walnut", "walrus", "wander", "warden", "warmth", "warp", "washer", "wasp", "water",
    "wattle", "wealth", "weasel", "weave", "wedge", "weight", "welder", "west", "wheat", "wheel",
    "whiff", "whisk", "white", "whole", "whoop", "wicker", "wicket", "widen", "widget", "widow",
    "width", "willow", "wince", "window", "winner", "winter", "wiper", "wisdom", "witch", "wombat",
    "wonder", "wooden", "woodsy", "worker", "world", "woven", "wreath", "wren", "wrench", "wrist",
    "writer", "yacht", "yarrow", "yeast", "yellow", "yodel", "yogurt", "yonder", "youth", "yucca",
    "zealot", "zebra", "zenith", "zephyr", "zero", "zest", "zigzag", "zinc", "zipper", "zither",
    "zodiac", "zombie", "zone", "zoom",
];
