# Deterministic generator for the sample inventory catalogue (Windows PowerShell 5.1, ASCII only).
# Dot-source this file. It never touches a database, Docker or the network: given a seed and an
# anchor date it returns the same items and stock movements every time, on any machine.
#
#   $catalog = New-SampleCatalog -Seed 20261119 -AnchorUtc ([datetime]'2026-11-19')
#
# What is generated (all numbers are fixed by this file, not by the seed):
#   1800 items = 12 categories x 150 products. SKU  SMP-<CAT>-<NNNNN>, where <CAT> is the three
#   letter category code and <NNNNN> runs 00001..01800 over the whole catalogue.
#   States: 1260 active and above minimum stock, 270 active low (0 < quantity <= minimum),
#   150 active out of stock (quantity 0), 120 archived (quantity 0).
#   6..14 simulated movements per item inside the 180 days before the anchor date. Every item's
#   running balance stays >= 0, its final balance equals its quantity, its first movement is an
#   opening receipt, and an archived item ends with a write-off that brings it to zero.
#
# Every movement reason starts with the batch prefix (see Get-SampleReasonPrefix), so simulated history
# can never be mistaken for real activity. Randomness comes from a seeded xorshift32 generator
# (SampleRandom), not from System.Random, so results do not depend on the .NET version.

Set-StrictMode -Version 2.0

$script:SampleGeneratorVersion = 'sample-catalog-v1'
$script:SampleItemCount = 1800
$script:SampleCategoryCount = 12
$script:SampleItemsPerCategory = 150
$script:SampleStateCounts = [ordered]@{ in = 1260; low = 270; out = 150; archived = 120 }
$script:SampleWindowDays = 180
$script:SampleMinMovements = 6
$script:SampleMaxMovements = 14
$script:SampleActorUsername = 'sample-import'
$script:SampleActorDisplayName = 'Sample Import (simulated history)'
$script:SampleActorRole = 'viewer'
$script:SampleDefaultSeed = 20261119

class SampleRandom {
    [int64] $State
    SampleRandom([int64]$seed) {
        $s = $seed % 4294967296
        if ($s -le 0) { $s = 2463534242 }
        $this.State = $s
        for ($i = 0; $i -lt 6; $i++) { [void]$this.NextRaw() }
    }
    # xorshift32: all arithmetic stays inside int64 and is masked to 32 bits.
    [int64] NextRaw() {
        $x = $this.State
        $x = $x -bxor (($x -shl 13) -band 4294967295)
        $x = $x -bxor ($x -shr 17)
        $x = $x -bxor (($x -shl 5) -band 4294967295)
        $this.State = $x
        return $x
    }
    # Uniform in (0, 1).
    [double] NextDouble() { return $this.NextRaw() / 4294967296.0 }
    # Uniform integer in [minimum, maximum], both included.
    [int] Next([int]$minimum, [int]$maximum) {
        if ($maximum -le $minimum) { return $minimum }
        return $minimum + [int][math]::Floor($this.NextDouble() * ($maximum - $minimum + 1))
    }
}

function New-SampleRandom {
    # One independent stream per (seed, name): the seed is hashed together with the stream name.
    param([Parameter(Mandatory)][int64]$Seed, [Parameter(Mandatory)][string]$Stream)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([Text.Encoding]::ASCII.GetBytes("$($script:SampleGeneratorVersion)|$Seed|$Stream")) }
    finally { $sha.Dispose() }
    $value = [int64]$bytes[0] + 256 * [int64]$bytes[1] + 65536 * [int64]$bytes[2] + 16777216 * [int64]$bytes[3]
    return [SampleRandom]::new($value)
}

# ---- catalogue definition -------------------------------------------------------------------
# One entry per category: 3 fictional brands x 10 product lines x 6 specifications = 180
# combinations, of which 150 are chosen per category. A line is  Name|base cost in US cents|pack|specs
# (specs separated by ';'). The base cost applies to the first specification; later ones cost more.

$script:SampleCategorySource = @(
    @{ Code = 'FAS'; Name = 'Fasteners and Hardware'; Brands = @('Alderpoint', 'Kestrel Fixings', 'Bramwell'); Lines = @(
        'Hex Bolt|1850|Box of 100|M6 x 30 mm Zinc;M6 x 50 mm Zinc;M8 x 30 mm Zinc;M8 x 50 mm Zinc;M10 x 40 mm Zinc;M10 x 70 mm Zinc',
        'Hex Nut|900|Box of 200|M6 Zinc;M8 Zinc;M10 Zinc;M12 Zinc;M8 Stainless A2;M10 Stainless A2',
        'Flat Washer|700|Box of 250|M5 Zinc;M6 Zinc;M8 Zinc;M10 Zinc;M8 Stainless A2;M10 Stainless A2',
        'Wood Screw|1200|Box of 200|4 x 30 mm Pozi;4 x 40 mm Pozi;5 x 50 mm Pozi;5 x 70 mm Pozi;6 x 80 mm Torx;6 x 100 mm Torx',
        'Machine Screw|1100|Box of 100|M3 x 10 mm;M4 x 12 mm;M4 x 20 mm;M5 x 16 mm;M5 x 25 mm;M6 x 30 mm',
        'Self-Drilling Screw|1500|Box of 100|#8 x 1 in;#10 x 1 in;#10 x 1-1/2 in;#12 x 1 in;#12 x 2 in;#14 x 3 in',
        'Concrete Anchor|2600|Box of 50|6 x 40 mm;8 x 50 mm;8 x 80 mm;10 x 60 mm;10 x 100 mm;12 x 120 mm',
        'Cable Tie|650|Bag of 100|100 mm Black;150 mm Black;200 mm Black;200 mm Natural;300 mm Black;380 mm Black',
        'Butt Hinge|350||50 mm Zinc;75 mm Zinc;100 mm Zinc;50 mm Brass;75 mm Brass;100 mm Brass',
        'Threaded Rod|950|1 m length|M6 Zinc;M8 Zinc;M10 Zinc;M12 Zinc;M8 Stainless A2;M10 Stainless A2') }
    @{ Code = 'HND'; Name = 'Hand Tools'; Brands = @('Harrowfield', 'Ironvale', 'Tolbrook'); Lines = @(
        'Claw Hammer|1800||8 oz Fiberglass;12 oz Fiberglass;16 oz Fiberglass;16 oz Steel;20 oz Steel;24 oz Steel',
        'Adjustable Wrench|1600||6 in;8 in;10 in;12 in;15 in;18 in',
        'Combination Wrench|900||8 mm;10 mm;13 mm;17 mm;19 mm;24 mm',
        'Screwdriver|700||Slotted 3 mm;Slotted 6 mm;Phillips PH1;Phillips PH2;Torx T20;Torx T25',
        'Pliers|1400||Slip Joint 6 in;Slip Joint 8 in;Needle Nose 6 in;Needle Nose 8 in;Locking 7 in;Locking 10 in',
        'Tape Measure|800||3 m;5 m;7.5 m;8 m Magnetic;10 m Heavy Duty;30 m Open Reel',
        'Utility Knife|700||Standard 18 mm;Standard 25 mm;Retractable 18 mm;Retractable 25 mm;Folding;Heavy Duty',
        'Hand Saw|1900||Panel 450 mm;Panel 550 mm;Tenon 250 mm;Hacksaw 300 mm;Pull Saw 240 mm;Coping',
        'Spirit Level|1500||230 mm;400 mm;600 mm;800 mm;1200 mm;1800 mm',
        'Socket Set|2800|Set|1/4 in Drive 24 pc;3/8 in Drive 32 pc;1/2 in Drive 40 pc;1/2 in Drive 60 pc;3/8 in Deep 20 pc;1/2 in Impact 18 pc') }
    @{ Code = 'PWR'; Name = 'Power Tool Accessories'; Brands = @('Torqueline', 'Bladecrest', 'Drillhaven'); Lines = @(
        'Twist Drill Bit Set|1200|Set|HSS 1-5 mm;HSS 1-10 mm;HSS 1.5-13 mm;Cobalt 1-10 mm;Cobalt 1.5-13 mm;Titanium 1-13 mm',
        'Masonry Drill Bit|700||5 x 100 mm;6 x 100 mm;8 x 120 mm;10 x 150 mm;12 x 200 mm;16 x 300 mm',
        'Circular Saw Blade|1900||165 mm 24T;185 mm 24T;185 mm 40T;210 mm 40T;254 mm 40T;254 mm 60T',
        'Jigsaw Blade|800|Pack of 5|Wood T144D;Wood T101B;Metal T118A;Metal T118B;Plastic T101BF;Multi-material',
        'Sanding Disc|900|Pack of 25|125 mm 40 grit;125 mm 80 grit;125 mm 120 grit;150 mm 80 grit;150 mm 120 grit;150 mm 240 grit',
        'Cutting Disc|1500|Pack of 10|115 x 1.0 mm Inox;125 x 1.0 mm Inox;125 x 1.6 mm Metal;180 x 1.6 mm Metal;230 x 1.9 mm Metal;230 x 3.0 mm Metal',
        'Driver Bit Set|1100|Set|PH2 25 mm 10 pc;PZ2 25 mm 10 pc;Torx 25 mm 15 pc;Mixed 32 pc;Mixed 56 pc;Mixed 100 pc',
        'Rechargeable Battery|3900||12 V 2.0 Ah;12 V 4.0 Ah;18 V 2.0 Ah;18 V 4.0 Ah;18 V 5.0 Ah;18 V 8.0 Ah',
        'Battery Charger|2900||12 V Standard;12 V Rapid;18 V Standard;18 V Rapid;18 V Dual Port;18 V Vehicle Adapter',
        'Hole Saw|900||22 mm;29 mm;35 mm;51 mm;68 mm;83 mm') }
    @{ Code = 'ELE'; Name = 'Electrical Supplies'; Brands = @('Ampera', 'Wirecraft', 'Linebridge'); Lines = @(
        'Building Wire|4800|Roll|Twin and Earth 1.5 mm2 25 m;Twin and Earth 1.5 mm2 100 m;Twin and Earth 2.5 mm2 25 m;Twin and Earth 2.5 mm2 100 m;Twin and Earth 6 mm2 25 m;Twin and Earth 6 mm2 50 m',
        'Extension Lead|1500||2 m 4-Way;3 m 4-Way;5 m 4-Way;10 m 4-Way;5 m 6-Way Surge;10 m 6-Way Surge',
        'Socket Outlet|600||Single White;Double White;Double Switched White;Single Black;Double Black;Double USB White',
        'Light Switch|450||1-Gang 1-Way;1-Gang 2-Way;2-Gang 1-Way;2-Gang 2-Way;3-Gang 2-Way;Dimmer 1-Gang',
        'Circuit Breaker|1100||6 A;10 A;16 A;20 A;32 A;40 A',
        'Cartridge Fuse|500|Pack of 10|5 x 20 mm 1 A;5 x 20 mm 3 A;5 x 20 mm 5 A;5 x 20 mm 10 A;6.3 x 32 mm 13 A;6.3 x 32 mm 16 A',
        'Wire Connector|700|Box of 100|2-Port;3-Port;5-Port;Lever 2-Port;Lever 3-Port;Lever 5-Port',
        'Cable Conduit|800|3 m length|16 mm;20 mm;25 mm;32 mm;40 mm;50 mm',
        'Insulation Tape|250|Roll|19 mm x 20 m Black;19 mm x 20 m Red;19 mm x 20 m Blue;19 mm x 20 m Yellow;19 mm x 20 m White;25 mm x 33 m Black',
        'Junction Box|650||IP55 80 x 80 mm;IP55 100 x 100 mm;IP55 150 x 110 mm;IP65 100 x 100 mm;IP65 150 x 110 mm;IP65 200 x 150 mm') }
    @{ Code = 'PLM'; Name = 'Plumbing'; Brands = @('Aquaform', 'Brookline', 'Tidewell'); Lines = @(
        'Copper Pipe|2400|3 m length|10 mm;15 mm;22 mm;28 mm;35 mm;42 mm',
        'Compression Elbow|400||10 mm;15 mm;22 mm;28 mm;35 mm;42 mm',
        'Ball Valve|900||1/2 in;3/4 in;1 in;1-1/4 in;1-1/2 in;2 in',
        'PTFE Thread Tape|150|Roll|12 mm x 12 m;12 mm x 25 m;19 mm x 12 m;19 mm x 25 m;Gas 12 mm x 12 m;Gas 19 mm x 12 m',
        'PVC Waste Pipe|700|3 m length|32 mm;40 mm;50 mm;75 mm;110 mm;160 mm',
        'Tap|2200||Basin Mixer Chrome;Basin Mixer Black;Kitchen Mixer Chrome;Kitchen Mixer Black;Bib Tap Chrome;Garden Tap Brass',
        'Flexible Hose Connector|500||15 mm x 300 mm;15 mm x 500 mm;15 mm x 750 mm;22 mm x 300 mm;22 mm x 500 mm;22 mm x 750 mm',
        'Pipe Clip|600|Pack of 20|15 mm;22 mm;28 mm;32 mm;40 mm;50 mm',
        'Silicone Sealant|600|Cartridge|Clear 310 ml;White 310 ml;Grey 310 ml;Black 310 ml;Sanitary White 310 ml;Sanitary Clear 310 ml',
        'Pipe Insulation|450||15 mm x 1 m;22 mm x 1 m;28 mm x 1 m;15 mm x 2 m;22 mm x 2 m;28 mm x 2 m') }
    @{ Code = 'SAF'; Name = 'Safety and PPE'; Brands = @('Wardline', 'Brightguard', 'Safecraft'); Lines = @(
        'Safety Gloves|600|Pair|Nitrile Coated S;Nitrile Coated M;Nitrile Coated L;Nitrile Coated XL;Cut Level 5 M;Cut Level 5 L',
        'Safety Glasses|500||Clear;Grey Tint;Amber;Clear Anti-Fog;Grey Anti-Fog;Over-Glasses Clear',
        'Hard Hat|1400||White;Yellow;Orange;Blue;Red;Vented Yellow',
        'Ear Defenders|1800||SNR 27 dB;SNR 30 dB;SNR 34 dB;Foldable SNR 28 dB;Slim SNR 25 dB;Headband SNR 31 dB',
        'Dust Mask|1800|Box of 20|FFP1;FFP2;FFP2 Valved;FFP3;FFP3 Valved;FFP3 Folding',
        'High-Visibility Vest|700||Yellow M;Yellow L;Yellow XL;Orange M;Orange L;Orange XL',
        'Safety Boots|4200|Pair|UK 7;UK 8;UK 9;UK 10;UK 11;UK 12',
        'First Aid Kit|1500||10 Person;20 Person;50 Person;Vehicle;Burns Kit;Eyewash Station',
        'Traffic Cone|1200||450 mm;500 mm;750 mm;1000 mm;Reflective 750 mm;Reflective 1000 mm',
        'Knee Pads|1600|Pair|Foam Standard;Foam Heavy Duty;Gel Standard;Gel Heavy Duty;Hard Cap;Hard Cap Gel') }
    @{ Code = 'CLN'; Name = 'Cleaning and Janitorial'; Brands = @('Brightwell', 'Sparkdale', 'Cleanora'); Lines = @(
        'Multi-Surface Cleaner|500|Bottle|500 ml Citrus;750 ml Citrus;750 ml Lavender;1 L Unscented;5 L Citrus;5 L Unscented',
        'Bin Liners|800|Roll of 50|30 L Black;50 L Black;80 L Black;120 L Black;240 L Black;240 L Heavy Duty',
        'Microfibre Cloth|600|Pack of 10|Blue 300 mm;Red 300 mm;Green 300 mm;Yellow 300 mm;Blue 400 mm;Red 400 mm',
        'Mop Head|700||Cotton 250 g;Cotton 350 g;Cotton 450 g;Microfibre 300 mm;Microfibre 400 mm;Flat 450 mm',
        'Disinfectant Wipes|600|Tub of 200|Lemon;Fresh Linen;Unscented;Anti-bacterial Lemon;Anti-bacterial Unscented;Heavy Duty',
        'Hand Soap|400|Bottle|250 ml Pump;500 ml Pump;1 L Refill;5 L Refill;Antibacterial 500 ml;Antibacterial 5 L',
        'Paper Towel|900|Case of 12|2-Ply White Roll;2-Ply Blue Roll;3-Ply White Roll;Z-Fold White;Z-Fold Green;Industrial Roll 400 m',
        'Sponge Scourer|300|Pack of 10|Standard;Heavy Duty;Non-Scratch;Large Standard;Large Heavy Duty;Large Non-Scratch',
        'Dust Pan and Brush|900|Set|Standard;Long Handle;Heavy Duty;Lobby;Outdoor;Magnetic',
        'Household Gloves|400|Pair|Yellow S;Yellow M;Yellow L;Yellow XL;Blue M;Blue L') }
    @{ Code = 'OFF'; Name = 'Office Supplies'; Brands = @('Paperline', 'Inkfield', 'Penmark'); Lines = @(
        'Copy Paper|1200|Ream of 500|A4 70 gsm;A4 80 gsm;A4 100 gsm;A3 80 gsm;Letter 20 lb;Letter 24 lb',
        'Ballpoint Pen|600|Box of 50|Blue Fine;Black Fine;Red Fine;Blue Medium;Black Medium;Red Medium',
        'Highlighter|500|Pack of 10|Yellow;Pink;Green;Orange;Blue;Assorted',
        'Ring Binder|700||A4 2-Ring 25 mm;A4 2-Ring 40 mm;A4 4-Ring 25 mm;A4 4-Ring 40 mm;A4 Lever Arch 70 mm;A4 Lever Arch 80 mm',
        'Sticky Notes|400|Pack of 12|38 x 51 mm Yellow;76 x 76 mm Yellow;76 x 127 mm Yellow;76 x 76 mm Assorted;76 x 127 mm Assorted;102 x 152 mm Yellow',
        'Stapler|900||Desktop Half-Strip;Desktop Full-Strip;Heavy Duty 50 Sheet;Heavy Duty 100 Sheet;Mini;Long Reach',
        'Staples|250|Box of 5000|24/6;26/6;23/8;23/13;23/17;23/20',
        'Whiteboard Marker|600|Pack of 12|Black Bullet;Blue Bullet;Red Bullet;Green Bullet;Assorted Bullet;Black Chisel',
        'Envelope|800|Box of 500|DL White;DL Window;C5 White;C5 Window;C4 White;C4 Window',
        'Filing Folder|900|Pack of 100|A4 Manila;A4 Manila Heavy;A4 Coloured Assorted;Foolscap Manila;Foolscap Heavy;Letter Manila') }
    @{ Code = 'PKG'; Name = 'Packaging and Shipping'; Brands = @('Boxwell', 'Parcelmark', 'Wrapcraft'); Lines = @(
        'Corrugated Carton|3800|Bundle of 25|300 x 200 x 150 mm;400 x 300 x 200 mm;500 x 400 x 300 mm;600 x 400 x 400 mm;800 x 600 x 500 mm;1000 x 600 x 600 mm',
        'Packing Tape|300|Roll|48 mm x 66 m Clear;48 mm x 66 m Brown;48 mm x 132 m Clear;48 mm x 132 m Brown;75 mm x 66 m Clear;75 mm x 66 m Brown',
        'Bubble Wrap|1900|Roll|300 mm x 10 m;300 mm x 50 m;500 mm x 50 m;750 mm x 50 m;1000 mm x 50 m;1500 mm x 100 m',
        'Stretch Film|1300|Roll|250 mm x 150 m;400 mm x 150 m;500 mm x 150 m;500 mm x 300 m;500 mm x 450 m;500 mm x 600 m',
        'Padded Mailer|1500|Box of 100|100 x 165 mm;150 x 215 mm;180 x 265 mm;230 x 330 mm;260 x 350 mm;320 x 455 mm',
        'Poly Bag|900|Pack of 500|100 x 150 mm;150 x 200 mm;200 x 300 mm;300 x 400 mm;400 x 600 mm;500 x 750 mm',
        'Shipping Label|1100|Roll of 500|100 x 50 mm;100 x 75 mm;100 x 100 mm;100 x 150 mm;A6 Perforated;A5 Perforated',
        'Pallet Strapping|2400|Reel|12 mm Polypropylene;15 mm Polypropylene;19 mm Polypropylene;12 mm Polyester;16 mm Polyester;19 mm Polyester',
        'Void Fill Paper|2000|Roll|380 mm x 450 m;380 mm x 700 m;500 mm x 450 m;500 mm x 700 m;750 mm x 450 m;750 mm x 700 m',
        'Edge Protector|1000|Bundle of 50|35 x 35 x 3 mm 1 m;35 x 35 x 3 mm 1.5 m;50 x 50 x 3 mm 1 m;50 x 50 x 3 mm 1.5 m;50 x 50 x 4 mm 2 m;60 x 60 x 4 mm 2 m') }
    @{ Code = 'LGT'; Name = 'Lighting'; Brands = @('Luxbridge', 'Brightfield', 'Glowmere'); Lines = @(
        'LED Bulb|400||A60 E27 8 W Warm;A60 E27 8 W Cool;A60 E27 12 W Warm;A60 E27 12 W Cool;B22 8 W Warm;B22 12 W Warm',
        'LED Downlight|900||Fixed 5 W Warm;Fixed 5 W Cool;Fixed 8 W Warm;Fixed 8 W Cool;Dimmable 8 W Warm;Dimmable 12 W Warm',
        'LED Batten|1900||600 mm 10 W;1200 mm 20 W;1200 mm 36 W;1500 mm 36 W;1500 mm 50 W;1800 mm 50 W',
        'LED Panel|2900||300 x 300 mm 18 W;600 x 600 mm 36 W;600 x 600 mm 40 W;300 x 1200 mm 36 W;600 x 1200 mm 40 W;600 x 1200 mm 60 W',
        'Floodlight|2200||10 W;20 W;30 W;50 W;100 W;150 W',
        'Emergency Light|3400||Maintained Bulkhead;Non-Maintained Bulkhead;Exit Sign Wall;Exit Sign Ceiling;Twin Spot;Recessed Downlight',
        'Torch|1500||Pocket 150 lm;Pocket 300 lm;Handheld 500 lm;Handheld 1000 lm;Headlamp 300 lm;Headlamp 600 lm',
        'Work Light|3800||10 W Rechargeable;20 W Rechargeable;30 W Rechargeable;50 W Rechargeable;Tripod 30 W;Tripod 50 W',
        'Batten Lamp Holder|300||E27 White;E27 Black;B22 White;B22 Black;E14 White;E14 Black',
        'PIR Sensor|1600||Wall 180 deg;Wall 220 deg;Ceiling 360 deg;Ceiling 360 deg Surface;Outdoor 180 deg;Outdoor 240 deg') }
    @{ Code = 'PNT'; Name = 'Paint and Coatings'; Brands = @('Tintmark', 'Hollowell', 'Brushfield'); Lines = @(
        'Interior Emulsion|2200|Tin|Brilliant White 2.5 L;Brilliant White 5 L;Magnolia 2.5 L;Magnolia 5 L;Pale Grey 2.5 L;Pale Grey 5 L',
        'Gloss Paint|2600|Tin|White 750 ml;White 2.5 L;Black 750 ml;Black 2.5 L;Cream 750 ml;Cream 2.5 L',
        'Wood Primer|2000|Tin|White 750 ml;White 2.5 L;Grey 750 ml;Grey 2.5 L;Pink 750 ml;Pink 2.5 L',
        'Masonry Paint|3000|Tin|Smooth White 5 L;Smooth White 10 L;Smooth Grey 5 L;Smooth Grey 10 L;Textured White 5 L;Textured White 10 L',
        'Paint Brush|400||13 mm;25 mm;38 mm;50 mm;63 mm;75 mm',
        'Roller Sleeve|500||230 mm Short Pile;230 mm Medium Pile;230 mm Long Pile;180 mm Short Pile;180 mm Medium Pile;100 mm Mini',
        'Masking Tape|300|Roll|19 mm x 50 m;25 mm x 50 m;38 mm x 50 m;50 mm x 50 m;Low Tack 25 mm;Low Tack 50 mm',
        'Dust Sheet|600||Polythene 3.6 x 2.7 m;Polythene 3.6 x 5.4 m;Cotton 3.6 x 2.7 m;Cotton 3.6 x 5.4 m;Fleece 1 x 25 m Roll;Fleece 2 x 25 m Roll',
        'Wood Stain|1600|Tin|Oak 750 ml;Walnut 750 ml;Mahogany 750 ml;Oak 2.5 L;Walnut 2.5 L;Mahogany 2.5 L',
        'Wall Filler|700|Tub|Interior 600 g;Interior 1.5 kg;Exterior 600 g;Exterior 1.5 kg;Quick Dry 600 g;Quick Dry 1.5 kg') }
    @{ Code = 'NET'; Name = 'IT and Networking Accessories'; Brands = @('Netweave', 'Portline', 'Linkcrest'); Lines = @(
        'Ethernet Patch Cable|400||Cat6 0.5 m;Cat6 1 m;Cat6 2 m;Cat6 3 m;Cat6 5 m;Cat6 10 m',
        'USB Cable|500||USB-C to USB-C 1 m;USB-C to USB-C 2 m;USB-A to USB-C 1 m;USB-A to USB-C 2 m;USB-A to Micro 1 m;USB-A to Micro 2 m',
        'HDMI Cable|700||1 m 4K;2 m 4K;3 m 4K;5 m 4K;10 m 4K;15 m 4K',
        'Network Switch|2800||5-Port Gigabit;8-Port Gigabit;16-Port Gigabit;24-Port Gigabit;24-Port PoE+;48-Port Gigabit',
        'Patch Panel|2200||12-Port Cat6;24-Port Cat6;24-Port Cat6A;48-Port Cat6;24-Port Shielded;48-Port Shielded',
        'Keyboard|1800||Wired Full-Size;Wired Compact;Wireless Full-Size;Wireless Compact;Backlit Wired;Backlit Wireless',
        'Mouse|900||Wired Optical;Wired Ergonomic;Wireless Optical;Wireless Ergonomic;Wireless Silent;Bluetooth Compact',
        'Surge Protector|1700||4-Way 1 m;4-Way 2 m;6-Way 2 m;6-Way 3 m;8-Way 2 m;8-Way 3 m',
        'USB Flash Drive|600||16 GB;32 GB;64 GB;128 GB;256 GB;512 GB',
        'Cable Management Sleeve|700||10 mm x 2 m;15 mm x 2 m;20 mm x 2 m;25 mm x 3 m;32 mm x 3 m;50 mm x 3 m') }
)

$script:SampleReceiptLabels = @(
    @('Purchase order receipt', 55), @('Supplier delivery', 20), @('Customer return', 10),
    @('Cycle count adjustment (increase)', 10), @('Transfer in from another location', 5))
$script:SampleWithdrawalLabels = @(
    @('Customer order shipment', 45), @('Work order issue', 25), @('Internal use', 10),
    @('Cycle count adjustment (decrease)', 8), @('Damaged stock write-off', 7), @('Transfer out to another location', 5))
$script:SampleOpeningLabel = 'Opening stock'
$script:SampleRetireLabel = 'Retired from catalogue: remaining stock written off'

function Get-SampleCatalogSpec {
    # Parsed category definitions: Code, Name, Brands, Lines (Name, BaseCents, Pack, Specs).
    $categories = @()
    foreach ($source in $script:SampleCategorySource) {
        $lines = @()
        foreach ($text in $source.Lines) {
            $parts = $text.Split('|')
            $lines += [pscustomobject]@{ Name = $parts[0]; BaseCents = [int]$parts[1]; Pack = $parts[2]; Specs = @($parts[3].Split(';')) }
        }
        $categories += [pscustomobject]@{ Code = $source.Code; Name = $source.Name; Brands = @($source.Brands); Lines = $lines }
    }
    return $categories
}

function Get-SampleBatchTag {
    param([Parameter(Mandatory)][int64]$Seed, [Parameter(Mandatory)][datetime]$AnchorUtc)
    return ('{0}-{1}-s{2}' -f $script:SampleGeneratorVersion, $AnchorUtc.ToString('yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture), $Seed)
}

function Get-SampleReasonPrefix {
    # Every generated movement reason is  "<prefix>: <event>".
    param([Parameter(Mandatory)][string]$BatchTag)
    return "Simulated history; imported by sample-import [batch $BatchTag]"
}

function Get-SampleWeightedLabel {
    param($Rng, $Table)
    $roll = $Rng.Next(1, 100)
    $sum = 0
    foreach ($entry in $Table) {
        $sum += $entry[1]
        if ($roll -le $sum) { return [string]$entry[0] }
    }
    return [string]$Table[0][0]
}

function Get-SampleDay {
    # Day offset (days before the anchor date) moved off weekends most of the time, and away from the
    # 29..31 day boundary that "last 30 days" reports use, so those reports do not depend on the hour of the day.
    param($Rng, [datetime]$Anchor, [int]$Day)
    $weekday = $Anchor.AddDays(-$Day).DayOfWeek
    if ($weekday -eq [DayOfWeek]::Saturday -or $weekday -eq [DayOfWeek]::Sunday) {
        if ($Rng.NextDouble() -lt 0.85) {
            $forward = 1; $backward = 2
            if ($weekday -eq [DayOfWeek]::Saturday) { $forward = 2; $backward = 1 }
            if ($Day - $forward -ge 1) { $Day = $Day - $forward } else { $Day = $Day + $backward }
        }
    }
    if ($Day -ge 29 -and $Day -le 31) {
        if ($Day -eq 29) { $Day = 28 }
        elseif ($Day -eq 31) { $Day = 32 }
        elseif ($Rng.NextDouble() -lt 0.5) { $Day = 28 }
        else { $Day = 32 }
    }
    return [math]::Max(1, [math]::Min($script:SampleWindowDays, $Day))
}

function Get-SampleChanges {
    # Builds the stock changes of one item BACKWARDS from its final quantity, so the final balance is exact
    # and the running balance never drops below zero. Returns an int[] in chronological order.
    param($Rng, [int]$Quantity, [int]$Minimum, [int]$Count)
    $scale = [math]::Max(4, $Minimum)
    $changes = New-Object 'int[]' $Count
    $balance = $Quantity
    for ($k = $Count - 1; $k -ge 1; $k--) {
        $receipt = $false
        if ($balance -ge 2) {
            $chance = 0.2 + ($balance / $scale - 0.8) / 3.0
            $chance = [math]::Min(0.9, [math]::Max(0.1, $chance))
            $receipt = ($Rng.NextDouble() -lt $chance)
        }
        if ($receipt) {
            $size = [int][math]::Round($scale * (0.5 + 2.0 * $Rng.NextDouble()))
            $size = [math]::Max(1, [math]::Min($size, $balance - 1))
            $changes[$k] = $size
            $balance = $balance - $size
        }
        else {
            $size = [int][math]::Round($scale * (0.1 + 0.6 * $Rng.NextDouble()))
            $size = [math]::Max(1, $size)
            $changes[$k] = -$size
            $balance = $balance + $size
        }
    }
    $changes[0] = $balance   # the opening receipt: whatever stock the later events were built on (always >= 1)
    return , $changes
}

function Get-SampleEventTimes {
    param($Rng, [datetime]$Anchor, [int]$Count, [string]$State)
    switch ($State) {
        'in' { $lastDay = 1 + [int][math]::Floor($Rng.NextDouble() * $Rng.NextDouble() * 40) }
        'low' { $lastDay = $Rng.Next(1, 31) }
        'out' { $lastDay = $Rng.Next(1, 46) }
        default { $lastDay = $Rng.Next(20, 119) }
    }
    $firstDay = $lastDay + 40 + $Rng.Next(0, $script:SampleWindowDays - $lastDay - 40)
    $days = New-Object 'int[]' $Count
    $days[0] = $firstDay
    $days[$Count - 1] = $lastDay
    for ($i = 1; $i -lt $Count - 1; $i++) { $days[$i] = $lastDay + $Rng.Next(0, $firstDay - $lastDay) }
    $times = New-Object 'datetime[]' $Count
    for ($i = 0; $i -lt $Count; $i++) {
        $day = Get-SampleDay -Rng $Rng -Anchor $Anchor -Day $days[$i]
        $times[$i] = $Anchor.AddDays(-$day).AddSeconds(7 * 3600 + $Rng.Next(0, 11 * 3600 - 1))
    }
    [Array]::Sort($times)
    for ($i = 1; $i -lt $Count; $i++) {
        if ($times[$i] -le $times[$i - 1]) { $times[$i] = $times[$i - 1].AddMinutes(1) }
    }
    return , $times
}

function New-SampleCatalog {
    param(
        [int64]$Seed = $script:SampleDefaultSeed,
        [Parameter(Mandatory)][datetime]$AnchorUtc
    )
    if ($Seed -lt 1 -or $Seed -gt 2147483647) { throw 'Seed must be between 1 and 2147483647.' }
    if ($AnchorUtc.TimeOfDay.Ticks -ne 0) { throw 'AnchorUtc must be a date at 00:00:00 UTC.' }
    $anchor = [datetime]::SpecifyKind($AnchorUtc, [DateTimeKind]::Utc)
    $batchTag = Get-SampleBatchTag -Seed $Seed -AnchorUtc $anchor
    $reasonPrefix = Get-SampleReasonPrefix -BatchTag $batchTag
    $categories = Get-SampleCatalogSpec
    if ($categories.Count -ne $script:SampleCategoryCount) { throw 'The category table does not hold the expected number of categories.' }
    $brandFactors = @(0.92, 1.0, 1.18)

    $items = New-Object 'System.Collections.Generic.List[object]'
    $movements = New-Object 'System.Collections.Generic.List[object]'
    $sequence = 0

    for ($c = 0; $c -lt $categories.Count; $c++) {
        $category = $categories[$c]
        $categoryRng = New-SampleRandom -Seed $Seed -Stream "category-$($category.Code)"

        # 150 of the 180 brand x line x spec combinations, kept in line order.
        $order = New-Object 'System.Collections.Generic.List[int]'
        for ($i = 0; $i -lt 180; $i++) { $order.Add($i) }
        for ($i = 179; $i -gt 0; $i--) {
            $j = $categoryRng.Next(0, $i)
            $swap = $order[$i]; $order[$i] = $order[$j]; $order[$j] = $swap
        }
        $chosen = $order.GetRange(0, $script:SampleItemsPerCategory).ToArray()
        [Array]::Sort($chosen)

        # Item states of this category (totals over all categories are exactly SampleStateCounts).
        $lowCount = 22; if ($c -lt 6) { $lowCount = 23 }
        $outCount = 12; if (($c % 2) -eq 0) { $outCount = 13 }
        $archivedCount = 10
        $inCount = $script:SampleItemsPerCategory - $lowCount - $outCount - $archivedCount
        $states = New-Object 'System.Collections.Generic.List[string]'
        for ($i = 0; $i -lt $inCount; $i++) { $states.Add('in') }
        for ($i = 0; $i -lt $lowCount; $i++) { $states.Add('low') }
        for ($i = 0; $i -lt $outCount; $i++) { $states.Add('out') }
        for ($i = 0; $i -lt $archivedCount; $i++) { $states.Add('archived') }
        for ($i = $states.Count - 1; $i -gt 0; $i--) {
            $j = $categoryRng.Next(0, $i)
            $swap = $states[$i]; $states[$i] = $states[$j]; $states[$j] = $swap
        }

        for ($n = 0; $n -lt $script:SampleItemsPerCategory; $n++) {
            $combination = $chosen[$n]
            $line = $category.Lines[[int][math]::Floor($combination / 18)]
            $specIndex = [int][math]::Floor(($combination % 18) / 3)
            $brandIndex = $combination % 3
            $state = $states[$n]
            $sequence++
            $rng = New-SampleRandom -Seed $Seed -Stream "item-$sequence"

            $sku = 'SMP-{0}-{1:D5}' -f $category.Code, $sequence
            $name = 'Sample {0} {1} {2}' -f $category.Brands[$brandIndex], $line.Name, $line.Specs[$specIndex]
            if ($line.Pack) { $name = "$name, $($line.Pack)" }

            $cents = [int][math]::Round($line.BaseCents * (1.0 + 0.22 * $specIndex) * $brandFactors[$brandIndex] * (0.96 + 0.08 * $rng.NextDouble()), [MidpointRounding]::AwayFromZero)
            if ($cents -lt 25) { $cents = 25 }
            $unitCost = '{0}.{1:D2}' -f [int][math]::Floor($cents / 100), ($cents % 100)

            if ($cents -lt 1000) { $minimum = $rng.Next(24, 120) }
            elseif ($cents -lt 4000) { $minimum = $rng.Next(8, 48) }
            elseif ($cents -lt 10000) { $minimum = $rng.Next(4, 24) }
            else { $minimum = $rng.Next(2, 12) }

            switch ($state) {
                'in' { $quantity = $minimum + 1 + [int][math]::Floor($minimum * 2.2 * $rng.NextDouble()) }
                'low' { $quantity = [math]::Min($minimum, [math]::Max(1, [int][math]::Round($minimum * (0.1 + 0.9 * $rng.NextDouble())))) }
                'out' { $quantity = 0 }
                default { $quantity = 0; $minimum = $rng.Next(0, $minimum) }
            }

            $count = $rng.Next($script:SampleMinMovements, $script:SampleMaxMovements)
            $changes = Get-SampleChanges -Rng $rng -Quantity $quantity -Minimum $minimum -Count $count
            $times = Get-SampleEventTimes -Rng $rng -Anchor $anchor -Count $count -State $state

            for ($m = 0; $m -lt $count; $m++) {
                if ($m -eq 0) { $label = $script:SampleOpeningLabel }
                elseif ($changes[$m] -gt 0) { $label = Get-SampleWeightedLabel -Rng $rng -Table $script:SampleReceiptLabels }
                elseif ($state -eq 'archived' -and $m -eq $count - 1) { $label = $script:SampleRetireLabel }
                else { $label = Get-SampleWeightedLabel -Rng $rng -Table $script:SampleWithdrawalLabels }
                $movements.Add([pscustomobject]@{
                    ItemSeq = $sequence; Sku = $sku; Index = $m + 1; Change = [int]$changes[$m]
                    Reason = "${reasonPrefix}: $label"; CreatedAtUtc = $times[$m]
                })
            }

            $createdAt = $times[0].AddMinutes(-(5 + $rng.Next(0, 55))).AddSeconds(-$rng.Next(0, 59))
            $items.Add([pscustomobject]@{
                Seq = $sequence; Sku = $sku; Name = $name; CategoryCode = $category.Code; CategoryName = $category.Name
                State = $state; Quantity = $quantity; MinimumStock = $minimum; UnitCost = $unitCost; UnitCostCents = $cents
                Archived = ($state -eq 'archived'); CreatedAtUtc = $createdAt; MovementCount = $count
            })
        }
    }

    $stateCounts = [ordered]@{ in = 0; low = 0; out = 0; archived = 0 }
    $totalQuantity = [int64]0
    foreach ($item in $items) { $stateCounts[$item.State]++; $totalQuantity += $item.Quantity }
    $catalog = [pscustomobject]@{
        Generator = $script:SampleGeneratorVersion; Seed = $Seed; AnchorUtc = $anchor
        WindowStartUtc = $anchor.AddDays(-$script:SampleWindowDays); BatchTag = $batchTag; ReasonPrefix = $reasonPrefix
        Items = $items.ToArray(); Movements = $movements.ToArray()
        ItemCount = $items.Count; MovementCount = $movements.Count; TotalQuantity = $totalQuantity
        StateCounts = $stateCounts; DatasetSha256 = $null
    }
    $catalog.DatasetSha256 = Get-SampleCatalogSha256 -Catalog $catalog
    return $catalog
}

function Format-SampleTimestamp {
    param([datetime]$Value)
    return $Value.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) + '+00'
}

function Get-SampleCatalogSha256 {
    # Hash of every generated value, in a fixed text form. Equal catalogues have equal hashes.
    param([Parameter(Mandatory)]$Catalog)
    $builder = New-Object Text.StringBuilder
    foreach ($item in $Catalog.Items) {
        [void]$builder.Append('I|').Append($item.Seq).Append('|').Append($item.Sku).Append('|').Append($item.Name).Append('|').Append($item.State).Append('|')
        [void]$builder.Append($item.Quantity).Append('|').Append($item.MinimumStock).Append('|').Append($item.UnitCost).Append('|').Append($item.Archived).Append('|')
        [void]$builder.Append((Format-SampleTimestamp $item.CreatedAtUtc)).Append("`n")
    }
    foreach ($movement in $Catalog.Movements) {
        [void]$builder.Append('M|').Append($movement.ItemSeq).Append('|').Append($movement.Index).Append('|').Append($movement.Change).Append('|')
        [void]$builder.Append($movement.Reason).Append('|').Append((Format-SampleTimestamp $movement.CreatedAtUtc)).Append("`n")
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash((New-Object Text.UTF8Encoding($false)).GetBytes($builder.ToString())) }
    finally { $sha.Dispose() }
    return (-join ($hash | ForEach-Object { $_.ToString('x2') }))
}

function ConvertTo-SampleCopyField {
    # PostgreSQL COPY text format: backslash, tab, line feed and carriage return are escaped.
    param([string]$Text)
    return $Text.Replace('\', '\\').Replace("`t", '\t').Replace("`n", '\n').Replace("`r", '\r')
}

function ConvertTo-SampleCopyItems {
    # Rows for: COPY sample_stage_items (seq, sku, name, quantity, minimum_stock, unit_cost, archived, created_at, category, state)
    param([Parameter(Mandatory)]$Catalog)
    $builder = New-Object Text.StringBuilder
    foreach ($item in $Catalog.Items) {
        $archived = 'f'; if ($item.Archived) { $archived = 't' }
        $fields = @($item.Seq, (ConvertTo-SampleCopyField $item.Sku), (ConvertTo-SampleCopyField $item.Name), $item.Quantity, $item.MinimumStock,
            $item.UnitCost, $archived, (Format-SampleTimestamp $item.CreatedAtUtc), $item.CategoryCode, $item.State)
        [void]$builder.Append($fields -join "`t").Append("`n")
    }
    return $builder.ToString()
}

function ConvertTo-SampleCopyMovements {
    # Rows for: COPY sample_stage_movements (item_seq, move_seq, change, reason, created_at)
    param([Parameter(Mandatory)]$Catalog)
    $builder = New-Object Text.StringBuilder
    foreach ($movement in $Catalog.Movements) {
        $fields = @($movement.ItemSeq, $movement.Index, $movement.Change, (ConvertTo-SampleCopyField $movement.Reason), (Format-SampleTimestamp $movement.CreatedAtUtc))
        [void]$builder.Append($fields -join "`t").Append("`n")
    }
    return $builder.ToString()
}
