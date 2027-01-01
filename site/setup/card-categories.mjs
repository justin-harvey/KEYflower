// KEYflower: the merchant categories the card company accepts (Card Rail).
//
// Pinned copy of Stripe Issuing's category list (292 names), taken from
// https://docs.stripe.com/issuing/categories on 2026-12-31. Stripe refuses any
// other name in spending controls, so the card policy (agent/card.mjs) refuses
// it too, at the moment the owner writes the policy, with a suggestion, not
// later at Stripe with none (Justin, 2026-12-31).
//
// One list, three readers: agent/card.mjs (validation), `kf wallet card
// categories` (search), and the setup portal's card policy builder, which
// loads a byte-identical copy at site/setup/card-categories.mjs
// (test/setup-build.mjs checks the two match). Pure data plus small helpers: no
// imports, so the same file runs in Node and in the browser.
//
// Each row: [name, label, MCC]. Dashes in labels are plain hyphens.

export const STRIPE_CATEGORY_SOURCE = "https://docs.stripe.com/issuing/categories";
export const STRIPE_CATEGORY_PINNED_AT = "2026-12-31";

export const STRIPE_CATEGORIES = Object.freeze([
  ["ac_refrigeration_repair", "A/C, Refrigeration Repair", "7623"],
  ["accounting_bookkeeping_services", "Accounting/Bookkeeping Services", "8931"],
  ["advertising_services", "Advertising Services", "7311"],
  ["agricultural_cooperative", "Agricultural Cooperative", "0763"],
  ["airlines_air_carriers", "Airlines, Air Carriers", "4511"],
  ["airports_flying_fields", "Airports, Flying Fields", "4582"],
  ["ambulance_services", "Ambulance Services", "4119"],
  ["amusement_parks_carnivals", "Amusement Parks/Carnivals", "7996"],
  ["antique_reproductions", "Antique Reproductions", "5937"],
  ["antique_shops", "Antique Shops", "5932"],
  ["aquariums", "Aquariums", "7998"],
  ["architectural_surveying_services", "Architectural/Surveying Services", "8911"],
  ["art_dealers_and_galleries", "Art Dealers and Galleries", "5971"],
  ["artists_supply_and_craft_shops", "Artists Supply and Craft Shops", "5970"],
  ["auto_body_repair_shops", "Auto Body Repair Shops", "7531"],
  ["auto_paint_shops", "Auto Paint Shops", "7535"],
  ["auto_service_shops", "Auto Service Shops", "7538"],
  ["auto_and_home_supply_stores", "Auto and Home Supply Stores", "5531"],
  ["automated_cash_disburse", "Automated Cash Disburse", "6011"],
  ["automated_fuel_dispensers", "Automated Fuel Dispensers", "5542"],
  ["automobile_associations", "Automobile Associations", "8675"],
  ["automotive_parts_and_accessories_stores", "Automotive Parts and Accessories Stores", "5533"],
  ["automotive_tire_stores", "Automotive Tire Stores", "5532"],
  ["bail_and_bond_payments", "Bail and Bond Payments (payment to the surety for the bond, not the actual bond paid to the government agency)", "9223"],
  ["bakeries", "Bakeries", "5462"],
  ["bands_orchestras", "Bands, Orchestras", "7929"],
  ["barber_and_beauty_shops", "Barber and Beauty Shops", "7230"],
  ["betting_casino_gambling", "Betting/Casino Gambling", "7995"],
  ["bicycle_shops", "Bicycle Shops", "5940"],
  ["billiard_pool_establishments", "Billiard/Pool Establishments", "7932"],
  ["boat_dealers", "Boat Dealers", "5551"],
  ["boat_rentals_and_leases", "Boat Rentals and Leases", "4457"],
  ["book_stores", "Book Stores", "5942"],
  ["books_periodicals_and_newspapers", "Books, Periodicals, and Newspapers", "5192"],
  ["bowling_alleys", "Bowling Alleys", "7933"],
  ["bus_lines", "Bus Lines", "4131"],
  ["business_secretarial_schools", "Business/Secretarial Schools", "8244"],
  ["buying_shopping_services", "Buying/Shopping Services", "7278"],
  ["cable_satellite_and_other_pay_television_and_radio", "Cable, Satellite, and Other Pay Television and Radio", "4899"],
  ["camera_and_photographic_supply_stores", "Camera and Photographic Supply Stores", "5946"],
  ["candy_nut_and_confectionery_stores", "Candy, Nut, and Confectionery Stores", "5441"],
  ["car_rental_agencies", "Car Rental Agencies", "7512"],
  ["car_washes", "Car Washes", "7542"],
  ["car_and_truck_dealers_new_used", "Car and Truck Dealers (New & Used) Sales, Service, Repairs Parts and Leasing", "5511"],
  ["car_and_truck_dealers_used_only", "Car and Truck Dealers (Used Only) Sales, Service, Repairs Parts and Leasing", "5521"],
  ["carpentry_services", "Carpentry Services", "1750"],
  ["carpet_upholstery_cleaning", "Carpet/Upholstery Cleaning", "7217"],
  ["caterers", "Caterers", "5811"],
  ["charitable_and_social_service_organizations_fundraising", "Charitable and Social Service Organizations - Fundraising", "8398"],
  ["chemicals_and_allied_products", "Chemicals and Allied Products (Not Elsewhere Classified)", "5169"],
  ["child_care_services", "Child Care Services", "8351"],
  ["childrens_and_infants_wear_stores", "Childrens and Infants Wear Stores", "5641"],
  ["chiropodists_podiatrists", "Chiropodists, Podiatrists", "8049"],
  ["chiropractors", "Chiropractors", "8041"],
  ["cigar_stores_and_stands", "Cigar Stores and Stands", "5993"],
  ["civic_social_fraternal_associations", "Civic, Social, Fraternal Associations", "8641"],
  ["cleaning_and_maintenance", "Cleaning and Maintenance", "7349"],
  ["clothing_rental", "Clothing Rental", "7296"],
  ["colleges_universities", "Colleges, Universities", "8220"],
  ["commercial_equipment", "Commercial Equipment (Not Elsewhere Classified)", "5046"],
  ["commercial_footwear", "Commercial Footwear", "5139"],
  ["commercial_photography_art_and_graphics", "Commercial Photography, Art and Graphics", "7333"],
  ["commuter_transport_and_ferries", "Commuter Transport, Ferries", "4111"],
  ["computer_network_services", "Computer Network Services", "4816"],
  ["computer_programming", "Computer Programming", "7372"],
  ["computer_repair", "Computer Repair", "7379"],
  ["computer_software_stores", "Computer Software Stores", "5734"],
  ["computers_peripherals_and_software", "Computers, Peripherals, and Software", "5045"],
  ["concrete_work_services", "Concrete Work Services", "1771"],
  ["construction_materials", "Construction Materials (Not Elsewhere Classified)", "5039"],
  ["consulting_public_relations", "Consulting, Public Relations", "7392"],
  ["correspondence_schools", "Correspondence Schools", "8241"],
  ["cosmetic_stores", "Cosmetic Stores", "5977"],
  ["counseling_services", "Counseling Services", "7277"],
  ["country_clubs", "Country Clubs", "7997"],
  ["courier_services", "Courier Services", "4215"],
  ["court_costs", "Court Costs, Including Alimony and Child Support - Courts of Law", "9211"],
  ["credit_reporting_agencies", "Credit Reporting Agencies", "7321"],
  ["cruise_lines", "Cruise Lines", "4411"],
  ["dairy_products_stores", "Dairy Products Stores", "5451"],
  ["dance_hall_studios_schools", "Dance Hall, Studios, Schools", "7911"],
  ["dating_escort_services", "Dating/Escort Services", "7273"],
  ["dentists_orthodontists", "Dentists, Orthodontists", "8021"],
  ["department_stores", "Department Stores", "5311"],
  ["detective_agencies", "Detective Agencies", "7393"],
  ["digital_goods_media", "Digital Goods Media - Books, Movies, Music", "5815"],
  ["digital_goods_applications", "Digital Goods - Applications (Excludes Games)", "5817"],
  ["digital_goods_games", "Digital Goods - Games", "5816"],
  ["digital_goods_large_volume", "Digital Goods - Large Digital Goods Merchant", "5818"],
  ["direct_marketing_catalog_merchant", "Direct Marketing - Catalog Merchant", "5964"],
  ["direct_marketing_combination_catalog_and_retail_merchant", "Direct Marketing - Combination Catalog and Retail Merchant", "5965"],
  ["direct_marketing_inbound_telemarketing", "Direct Marketing - Inbound Telemarketing", "5967"],
  ["direct_marketing_insurance_services", "Direct Marketing - Insurance Services", "5960"],
  ["direct_marketing_other", "Direct Marketing - Other", "5969"],
  ["direct_marketing_outbound_telemarketing", "Direct Marketing - Outbound Telemarketing", "5966"],
  ["direct_marketing_subscription", "Direct Marketing - Subscription", "5968"],
  ["direct_marketing_travel", "Direct Marketing - Travel", "5962"],
  ["discount_stores", "Discount Stores", "5310"],
  ["doctors", "Doctors", "8011"],
  ["door_to_door_sales", "Door-To-Door Sales", "5963"],
  ["drapery_window_covering_and_upholstery_stores", "Drapery, Window Covering, and Upholstery Stores", "5714"],
  ["drinking_places", "Drinking Places", "5813"],
  ["drug_stores_and_pharmacies", "Drug Stores and Pharmacies", "5912"],
  ["drugs_drug_proprietaries_and_druggist_sundries", "Drugs, Drug Proprietaries, and Druggist Sundries", "5122"],
  ["dry_cleaners", "Dry Cleaners", "7216"],
  ["durable_goods", "Durable Goods (Not Elsewhere Classified)", "5099"],
  ["duty_free_stores", "Duty Free Stores", "5309"],
  ["eating_places_restaurants", "Eating Places, Restaurants", "5812"],
  ["educational_services", "Educational Services", "8299"],
  ["electric_razor_stores", "Electric Razor Stores", "5997"],
  ["electric_vehicle_charging", "Electric Vehicle Charging", "5552"],
  ["electrical_parts_and_equipment", "Electrical Parts and Equipment", "5065"],
  ["electrical_services", "Electrical Services", "1731"],
  ["electronics_repair_shops", "Electronics Repair Shops", "7622"],
  ["electronics_stores", "Electronics Stores", "5732"],
  ["elementary_secondary_schools", "Elementary, Secondary Schools", "8211"],
  ["emergency_services_gcas_visa_use_only", "Emergency Services (GCAS) (Visa use only)", "9702"],
  ["employment_temp_agencies", "Employment/Temp Agencies", "7361"],
  ["equipment_rental", "Equipment Rental", "7394"],
  ["exterminating_services", "Exterminating Services", "7342"],
  ["family_clothing_stores", "Family Clothing Stores", "5651"],
  ["fast_food_restaurants", "Fast Food Restaurants", "5814"],
  ["financial_institutions", "Financial Institutions", "6012"],
  ["fines_government_administrative_entities", "Fines - Government Administrative Entities", "9222"],
  ["fireplace_fireplace_screens_and_accessories_stores", "Fireplace, Fireplace Screens, and Accessories Stores", "5718"],
  ["floor_covering_stores", "Floor Covering Stores", "5713"],
  ["florists", "Florists", "5992"],
  ["florists_supplies_nursery_stock_and_flowers", "Florists Supplies, Nursery Stock, and Flowers", "5193"],
  ["freezer_and_locker_meat_provisioners", "Freezer and Locker Meat Provisioners", "5422"],
  ["fuel_dealers_non_automotive", "Fuel Dealers (Non Automotive)", "5983"],
  ["funeral_services_crematories", "Funeral Services, Crematories", "7261"],
  ["furniture_repair_refinishing", "Furniture Repair, Refinishing", "7641"],
  ["furniture_home_furnishings_and_equipment_stores_except_appliances", "Furniture, Home Furnishings, and Equipment Stores, Except Appliances", "5712"],
  ["furriers_and_fur_shops", "Furriers and Fur Shops", "5681"],
  ["general_services", "General Services", "1520"],
  ["gift_card_novelty_and_souvenir_shops", "Gift, Card, Novelty, and Souvenir Shops", "5947"],
  ["glass_paint_and_wallpaper_stores", "Glass, Paint, and Wallpaper Stores", "5231"],
  ["glassware_crystal_stores", "Glassware, Crystal Stores", "5950"],
  ["golf_courses_public", "Golf Courses - Public", "7992"],
  ["government_licensed_online_casions_online_gambling_us_region_only", "Government Licensed On-line Casinos (On-Line Gambling)(US Region only)", "7801"],
  ["government_services", "Government Services (Not Elsewhere Classified)", "9399"],
  ["government_licensed_horse_dog_racing_us_region_only", "Government-Licensed Horse/Dog Racing (US Region only)", "7802"],
  ["government_owned_lotteries_non_us_region", "Government-Owned Lotteries (Non-US region)", "9406"],
  ["government_owned_lotteries_us_region_only", "Government-Owned Lotteries (US Region only)", "7800"],
  ["grocery_stores_supermarkets", "Grocery Stores, Supermarkets", "5411"],
  ["hardware_stores", "Hardware Stores", "5251"],
  ["hardware_equipment_and_supplies", "Hardware, Equipment, and Supplies", "5072"],
  ["health_and_beauty_spas", "Health and Beauty Spas", "7298"],
  ["hearing_aids_sales_and_supplies", "Hearing Aids Sales and Supplies", "5975"],
  ["heating_plumbing_a_c", "Heating, Plumbing, A/C", "1711"],
  ["hobby_toy_and_game_shops", "Hobby, Toy, and Game Shops", "5945"],
  ["home_supply_warehouse_stores", "Home Supply Warehouse Stores", "5200"],
  ["hospitals", "Hospitals", "8062"],
  ["hotels_motels_and_resorts", "Hotels, Motels, and Resorts", "7011"],
  ["household_appliance_stores", "Household Appliance Stores", "5722"],
  ["industrial_supplies", "Industrial Supplies (Not Elsewhere Classified)", "5085"],
  ["information_retrieval_services", "Information Retrieval Services", "7375"],
  ["insurance_default", "Insurance - Default", "6399"],
  ["insurance_underwriting_premiums", "Insurance Underwriting, Premiums", "6300"],
  ["intra_company_purchases", "Intra-Company Purchases", "9950"],
  ["jewelry_stores_watches_clocks_and_silverware_stores", "Jewelry Stores, Watches, Clocks, and Silverware Stores", "5944"],
  ["landscaping_services", "Landscaping Services", "0780"],
  ["laundries", "Laundries", "7211"],
  ["laundry_cleaning_services", "Laundry, Cleaning Services", "7210"],
  ["legal_services_attorneys", "Legal Services, Attorneys", "8111"],
  ["luggage_and_leather_goods_stores", "Luggage and Leather Goods Stores", "5948"],
  ["lumber_building_materials_stores", "Lumber, Building Materials Stores", "5211"],
  ["manual_cash_disburse", "Manual Cash Disburse", "6010"],
  ["marinas_service_and_supplies", "Marinas, Service and Supplies", "4468"],
  ["masonry_stonework_and_plaster", "Masonry, Stonework, and Plaster", "1740"],
  ["massage_parlors", "Massage Parlors", "7297"],
  ["medical_services", "Medical Services", "8099"],
  ["medical_and_dental_labs", "Medical and Dental Labs", "8071"],
  ["medical_dental_ophthalmic_and_hospital_equipment_and_supplies", "Medical, Dental, Ophthalmic, and Hospital Equipment and Supplies", "5047"],
  ["membership_organizations", "Membership Organizations", "8699"],
  ["mens_and_boys_clothing_and_accessories_stores", "Mens and Boys Clothing and Accessories Stores", "5611"],
  ["mens_womens_clothing_stores", "Mens, Womens Clothing Stores", "5691"],
  ["metal_service_centers", "Metal Service Centers", "5051"],
  ["miscellaneous_apparel_and_accessory_shops", "Miscellaneous Apparel and Accessory Shops", "5699"],
  ["miscellaneous_auto_dealers", "Miscellaneous Auto Dealers", "5599"],
  ["miscellaneous_business_services", "Miscellaneous Business Services", "7399"],
  ["miscellaneous_food_stores", "Miscellaneous Food Stores - Convenience Stores and Specialty Markets", "5499"],
  ["miscellaneous_general_merchandise", "Miscellaneous General Merchandise", "5399"],
  ["miscellaneous_general_services", "Miscellaneous General Services", "7299"],
  ["miscellaneous_home_furnishing_specialty_stores", "Miscellaneous Home Furnishing Specialty Stores", "5719"],
  ["miscellaneous_publishing_and_printing", "Miscellaneous Publishing and Printing", "2741"],
  ["miscellaneous_recreation_services", "Miscellaneous Recreation Services", "7999"],
  ["miscellaneous_repair_shops", "Miscellaneous Repair Shops", "7699"],
  ["miscellaneous_specialty_retail", "Miscellaneous Specialty Retail", "5999"],
  ["mobile_home_dealers", "Mobile Home Dealers", "5271"],
  ["motion_picture_theaters", "Motion Picture Theaters", "7832"],
  ["motor_freight_carriers_and_trucking", "Motor Freight Carriers and Trucking - Local and Long Distance, Moving and Storage Companies, and Local Delivery Services", "4214"],
  ["motor_homes_dealers", "Motor Homes Dealers", "5592"],
  ["motor_vehicle_supplies_and_new_parts", "Motor Vehicle Supplies and New Parts", "5013"],
  ["motorcycle_shops_and_dealers", "Motorcycle Shops and Dealers", "5571"],
  ["motorcycle_shops_dealers", "Motorcycle Shops, Dealers", "5561"],
  ["music_stores_musical_instruments_pianos_and_sheet_music", "Music Stores-Musical Instruments, Pianos, and Sheet Music", "5733"],
  ["news_dealers_and_newsstands", "News Dealers and Newsstands", "5994"],
  ["non_fi_money_orders", "Non-FI, Money Orders", "6051"],
  ["non_fi_stored_value_card_purchase_load", "Non-FI, Stored Value Card Purchase/Load", "6540"],
  ["nondurable_goods", "Nondurable Goods (Not Elsewhere Classified)", "5199"],
  ["nurseries_lawn_and_garden_supply_stores", "Nurseries, Lawn and Garden Supply Stores", "5261"],
  ["nursing_personal_care", "Nursing/Personal Care", "8050"],
  ["office_and_commercial_furniture", "Office and Commercial Furniture", "5021"],
  ["opticians_eyeglasses", "Opticians, Eyeglasses", "8043"],
  ["optometrists_ophthalmologist", "Optometrists, Ophthalmologist", "8042"],
  ["orthopedic_goods_prosthetic_devices", "Orthopedic Goods - Prosthetic Devices", "5976"],
  ["osteopaths", "Osteopaths", "8031"],
  ["package_stores_beer_wine_and_liquor", "Package Stores-Beer, Wine, and Liquor", "5921"],
  ["paints_varnishes_and_supplies", "Paints, Varnishes, and Supplies", "5198"],
  ["parking_lots_garages", "Parking Lots, Garages", "7523"],
  ["passenger_railways", "Passenger Railways", "4112"],
  ["pawn_shops", "Pawn Shops", "5933"],
  ["pet_shops_pet_food_and_supplies", "Pet Shops, Pet Food, and Supplies", "5995"],
  ["petroleum_and_petroleum_products", "Petroleum and Petroleum Products", "5172"],
  ["photo_developing", "Photo Developing", "7395"],
  ["photographic_studios", "Photographic Studios", "7221"],
  ["photographic_photocopy_microfilm_equipment_and_supplies", "Photographic, Photocopy, Microfilm Equipment, and Supplies", "5044"],
  ["picture_video_production", "Picture/Video Production", "7829"],
  ["piece_goods_notions_and_other_dry_goods", "Piece Goods, Notions, and Other Dry Goods", "5131"],
  ["plumbing_heating_equipment_and_supplies", "Plumbing, Heating Equipment, and Supplies", "5074"],
  ["political_organizations", "Political Organizations", "8651"],
  ["postal_services_government_only", "Postal Services - Government Only", "9402"],
  ["precious_stones_and_metals_watches_and_jewelry", "Precious Stones and Metals, Watches and Jewelry", "5094"],
  ["professional_services", "Professional Services", "8999"],
  ["public_warehousing_and_storage", "Public Warehousing and Storage - Farm Products, Refrigerated Goods, Household Goods, and Storage", "4225"],
  ["quick_copy_repro_and_blueprint", "Quick Copy, Repro, and Blueprint", "7338"],
  ["railroads", "Railroads", "4011"],
  ["real_estate_agents_and_managers_rentals", "Real Estate Agents and Managers - Rentals", "6513"],
  ["record_stores", "Record Stores", "5735"],
  ["recreational_vehicle_rentals", "Recreational Vehicle Rentals", "7519"],
  ["religious_goods_stores", "Religious Goods Stores", "5973"],
  ["religious_organizations", "Religious Organizations", "8661"],
  ["roofing_siding_sheet_metal", "Roofing/Siding, Sheet Metal", "1761"],
  ["secretarial_support_services", "Secretarial Support Services", "7339"],
  ["security_brokers_dealers", "Security Brokers/Dealers", "6211"],
  ["service_stations", "Service Stations", "5541"],
  ["sewing_needlework_fabric_and_piece_goods_stores", "Sewing, Needlework, Fabric, and Piece Goods Stores", "5949"],
  ["shoe_repair_hat_cleaning", "Shoe Repair/Hat Cleaning", "7251"],
  ["shoe_stores", "Shoe Stores", "5661"],
  ["small_appliance_repair", "Small Appliance Repair", "7629"],
  ["snowmobile_dealers", "Snowmobile Dealers", "5598"],
  ["special_trade_services", "Special Trade Services", "1799"],
  ["specialty_cleaning", "Specialty Cleaning", "2842"],
  ["sporting_goods_stores", "Sporting Goods Stores", "5941"],
  ["sporting_recreation_camps", "Sporting/Recreation Camps", "7032"],
  ["sports_clubs_fields", "Sports Clubs/Fields", "7941"],
  ["sports_and_riding_apparel_stores", "Sports and Riding Apparel Stores", "5655"],
  ["stamp_and_coin_stores", "Stamp and Coin Stores", "5972"],
  ["stationery_stores_office_and_school_supply_stores", "Stationery Stores, Office, and School Supply Stores", "5943"],
  ["stationary_office_supplies_printing_and_writing_paper", "Stationery, Office Supplies, Printing and Writing Paper", "5111"],
  ["swimming_pools_sales", "Swimming Pools Sales", "5996"],
  ["t_ui_travel_germany", "TUI Travel - Germany", "4723"],
  ["tailors_alterations", "Tailors, Alterations", "5697"],
  ["tax_payments_government_agencies", "Tax Payments - Government Agencies", "9311"],
  ["tax_preparation_services", "Tax Preparation Services", "7276"],
  ["taxicabs_limousines", "Taxicabs/Limousines", "4121"],
  ["telecommunication_equipment_and_telephone_sales", "Telecommunication Equipment and Telephone Sales", "4812"],
  ["telecommunication_services", "Telecommunication Services", "4814"],
  ["telegraph_services", "Telegraph Services", "4821"],
  ["tent_and_awning_shops", "Tent and Awning Shops", "5998"],
  ["testing_laboratories", "Testing Laboratories", "8734"],
  ["theatrical_ticket_agencies", "Theatrical Ticket Agencies", "7922"],
  ["timeshares", "Timeshares", "7012"],
  ["tire_retreading_and_repair", "Tire Retreading and Repair", "7534"],
  ["tolls_bridge_fees", "Tolls/Bridge Fees", "4784"],
  ["tourist_attractions_and_exhibits", "Tourist Attractions and Exhibits", "7991"],
  ["towing_services", "Towing Services", "7549"],
  ["trailer_parks_campgrounds", "Trailer Parks, Campgrounds", "7033"],
  ["transportation_services", "Transportation Services (Not Elsewhere Classified)", "4789"],
  ["travel_agencies_tour_operators", "Travel Agencies, Tour Operators", "4722"],
  ["truck_utility_trailer_rentals", "Truck/Utility Trailer Rentals", "7513"],
  ["typesetting_plate_making_and_related_services", "Typesetting, Plate Making, and Related Services", "2791"],
  ["typewriter_stores", "Typewriter Stores", "5978"],
  ["u_s_federal_government_agencies_or_departments", "U.S. Federal Government Agencies or Departments", "9405"],
  ["uniforms_commercial_clothing", "Uniforms, Commercial Clothing", "5137"],
  ["used_merchandise_and_secondhand_stores", "Used Merchandise and Secondhand Stores", "5931"],
  ["utilities", "Utilities", "4900"],
  ["variety_stores", "Variety Stores", "5331"],
  ["veterinary_services", "Veterinary Services", "0742"],
  ["video_amusement_game_supplies", "Video Amusement Game Supplies", "7993"],
  ["video_game_arcades", "Video Game Arcades", "7994"],
  ["video_tape_rental_stores", "Video Tape Rental Stores", "7841"],
  ["vocational_trade_schools", "Vocational/Trade Schools", "8249"],
  ["watch_jewelry_repair", "Watch/Jewelry Repair", "7631"],
  ["welding_repair", "Welding Repair", "7692"],
  ["wholesale_clubs", "Wholesale Clubs", "5300"],
  ["wig_and_toupee_stores", "Wig and Toupee Stores", "5698"],
  ["wires_money_orders", "Wires, Money Orders", "4829"],
  ["womens_accessory_and_specialty_shops", "Womens Accessory and Specialty Shops", "5631"],
  ["womens_ready_to_wear_stores", "Womens Ready-To-Wear Stores", "5621"],
  ["wrecking_and_salvage_yards", "Wrecking and Salvage Yards", "5935"],
].map((r) => Object.freeze({ name: r[0], label: r[1], mcc: r[2] })));

const BY_NAME = new Map(STRIPE_CATEGORIES.map((c) => [c.name, c]));

export const isStripeCategory = (name) => typeof name === "string" && BY_NAME.has(name);
export const categoryInfo = (name) => (typeof name === "string" ? BY_NAME.get(name) ?? null : null);

// "Computer Software Stores (computer_software_stores, MCC 5734)"
export const describeCategory = (c) => `${c.label} (${c.name}, MCC ${c.mcc})`;

const words = (s) => String(s).toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);

// Everyday words an owner types that the card company's names do not use.
// Search and "did you mean" both read it. Every target is a real name (the
// tests check).
export const CATEGORY_HINTS = Object.freeze({
  cloud: ["computer_network_services", "computer_programming", "digital_goods_applications"],
  hosting: ["computer_network_services", "computer_programming"],
  server: ["computer_network_services"],
  domain: ["computer_network_services"],
  saas: ["computer_software_stores", "digital_goods_applications", "computer_network_services"],
  api: ["computer_network_services", "computer_programming", "digital_goods_applications"],
  ai: ["computer_network_services", "computer_programming", "digital_goods_applications"],
  app: ["digital_goods_applications", "computer_software_stores"],
  apps: ["digital_goods_applications", "computer_software_stores"],
  software: ["computer_software_stores", "digital_goods_applications", "computers_peripherals_and_software"],
  ads: ["advertising_services"],
  marketing: ["advertising_services", "direct_marketing_subscription"],
  phone: ["telecommunication_services", "telecommunication_equipment_and_telephone_sales"],
  internet: ["computer_network_services", "telecommunication_services"],
  flight: ["airlines_air_carriers", "travel_agencies_tour_operators"],
  flights: ["airlines_air_carriers", "travel_agencies_tour_operators"],
  hotel: ["hotels_motels_and_resorts"],
  food: ["eating_places_restaurants", "fast_food_restaurants", "grocery_stores_supermarkets"],
  office: ["stationery_stores_office_and_school_supply_stores", "office_and_commercial_furniture"],
  shipping: ["courier_services"],
  gambling: ["betting_casino_gambling"],
});

const hinted = (w) => CATEGORY_HINTS[w] ?? [];

// Search by label, name or MCC. Every word of the query must appear (as the
// start of a word in the label or name, the MCC itself, or an everyday word
// listed in CATEGORY_HINTS). Empty query: all of them.
export function searchCategories(query, { limit = Infinity } = {}) {
  const q = words(query ?? "");
  const out = [];
  for (const c of STRIPE_CATEGORIES) {
    const hay = [...words(c.label), ...words(c.name)];
    if (q.every((w) => w === c.mcc || hay.some((h) => h.startsWith(w)) || hinted(w).includes(c.name))) out.push(c);
    if (out.length >= limit) break;
  }
  return out;
}

function editDistance(a, b) {
  const m = a.length, n = b.length;
  let prev = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) {
    const cur = [i];
    for (let j = 1; j <= n; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = cur;
  }
  return prev[n];
}

// How rare each word is across the list: "services" says little, "software" a lot.
const DF = new Map();
for (const c of STRIPE_CATEGORIES) for (const w of new Set([...words(c.name), ...words(c.label)])) DF.set(w, (DF.get(w) ?? 0) + 1);
const weight = (w) => Math.log((STRIPE_CATEGORIES.length + 1) / ((DF.get(w) ?? 0) + 1));
const stem = (w) => w.replace(/(ies|es|s)$/, "");

// The closest real categories to a name that is not one ("did you mean").
// Everyday words first (CATEGORY_HINTS), then shared rare words, then
// spelling. Returns [] rather than a guess with nothing in common.
export function suggestCategories(bad, n = 3) {
  const s = String(bad ?? "").toLowerCase();
  const bw = words(s);
  const out = [];
  for (const w of bw) for (const name of hinted(w)) if (!out.includes(name)) out.push(name);
  const scored = [];
  for (const c of STRIPE_CATEGORIES) {
    if (out.includes(c.name)) continue;
    const cw = [...new Set([...words(c.name), ...words(c.label)])];
    let score = 0;
    for (const w of bw) {
      if (w.length < 3) continue;
      const hit = cw.find((x) => x === w || stem(x) === stem(w) || (w.length >= 4 && x.startsWith(w)));
      if (hit) score += weight(hit);
    }
    const dist = editDistance(s, c.name);
    if (score > 0.5 || dist <= Math.max(2, Math.floor(s.length / 4))) scored.push({ c, score, dist });
  }
  scored.sort((a, b) => b.score - a.score || a.dist - b.dist || (a.c.name < b.c.name ? -1 : 1));
  return [...out.map(categoryInfo), ...scored.map((x) => x.c)].slice(0, n);
}
