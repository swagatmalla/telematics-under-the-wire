"""Fictional fleet, drivers, places and geo helpers. All data is synthetic."""

import math
from dataclasses import dataclass

CARRIER = "Ridgeline Freight Co."
CARRIER_DOT = "3194470"  # fictional USDOT number


@dataclass(frozen=True)
class Driver:
    driver_id: str
    name: str
    cdl_number: str
    cdl_state: str


@dataclass(frozen=True)
class Truck:
    vehicle_id: str
    vin: str
    driver: Driver
    start_odometer_mi: float
    start_engine_hours: float
    start_fuel_pct: float
    load: str


DRIVERS = {
    "D-1001": Driver("D-1001", "Priya Natarajan", "N536-7721-0094", "IL"),
    "D-1002": Driver("D-1002", "Luis Ortega", "O632-4410-8817", "IL"),
    "D-1003": Driver("D-1003", "Dale Whitaker", "W360-1185-2263", "IL"),
}

TRUCKS = {
    "T-101": Truck("T-101", "1XKYD49X0MJ400101", DRIVERS["D-1001"], 288_412.6, 11_204.3, 88.0,
                   "BOL 88190 - packaged foods, 22 pallets"),
    "T-102": Truck("T-102", "1XKYD49X2MJ400102", DRIVERS["D-1002"], 351_977.1, 13_870.9, 92.0,
                   "BOL 88204 - auto parts, 18 pallets"),
    "T-103": Truck("T-103", "1XKYD49X4MJ400103", DRIVERS["D-1003"], 412_650.4, 15_022.7, 95.0,
                   "BOL 88213 - consumer electronics (OLED TVs), 26 pallets, est. value $1.4M"),
}

# (lat, lon) waypoints. Straight segments between them approximate the highway.
PLACES = {
    "chicago_yard": (41.8370, -87.6460),      # Ridgeline yard, Bridgeport, Chicago IL
    "gary": (41.5934, -87.3464),
    "lafayette_rest": (40.4167, -86.8753),
    "indy_dc": (39.7300, -86.2800),
    "kalamazoo": (42.2917, -85.5872),
    "ann_arbor": (42.2808, -83.7430),
    "detroit_terminal": (42.3314, -83.0458),
    "joliet": (41.5250, -88.0817),
    "bloomington": (40.4842, -88.9937),
    "springfield_il": (39.7817, -89.6501),
    "litchfield_stop": (39.1890, -89.6380),   # "Prairie Star Travel Plaza" (fictional)
    "st_louis": (38.6270, -90.1994),
    "rolla": (37.9514, -91.7713),
    "springfield_mo": (37.2090, -93.2923),
    "joplin_warehouse": (37.0601, -94.4766),  # "2900 Quarry Line Rd, Joplin MO" (fictional)
}

PLACE_NAMES = {
    "chicago_yard": "Ridgeline Yard, Chicago, IL",
    "lafayette_rest": "I-65 Rest Area, Lafayette, IN",
    "indy_dc": "Consignee DC, Indianapolis, IN",
    "kalamazoo": "I-94 Truck Stop, Kalamazoo, MI",
    "detroit_terminal": "Consignee Terminal, Detroit, MI",
    "litchfield_stop": "Prairie Star Travel Plaza, Litchfield, IL",
    "joplin_warehouse": "Joplin, MO",
}

EARTH_RADIUS_MI = 3958.8


def haversine_mi(a, b):
    lat1, lon1, lat2, lon2 = map(math.radians, (*a, *b))
    dlat, dlon = lat2 - lat1, lon2 - lon1
    h = math.sin(dlat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2
    return 2 * EARTH_RADIUS_MI * math.asin(math.sqrt(h))


def bearing_deg(a, b):
    lat1, lon1, lat2, lon2 = map(math.radians, (*a, *b))
    y = math.sin(lon2 - lon1) * math.cos(lat2)
    x = math.cos(lat1) * math.sin(lat2) - math.sin(lat1) * math.cos(lat2) * math.cos(lon2 - lon1)
    return (math.degrees(math.atan2(y, x)) + 360) % 360


def lerp(a, b, f):
    return (a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f)


def route(*names):
    return [PLACES[n] for n in names]
