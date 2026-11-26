"""Read the same basic telemetry from AirSim map and RFlyUT array responses."""


def _components(value, fields):
    if isinstance(value, dict):
        return tuple(value[field] for field in fields)
    if isinstance(value, (list, tuple)) and len(value) == len(fields):
        return tuple(value)
    raise ValueError("unexpected telemetry component layout")


def get_multirotor_state(client, vehicle_name=""):
    """Return NED position and velocity, a WXYZ quaternion, and the timestamp."""
    raw = client.client.call("getMultirotorState", vehicle_name)
    try:
        if isinstance(raw, dict):
            kinematics = raw["kinematics_estimated"]
            timestamp = raw["timestamp"]
            landed_state = raw["landed_state"]
            position = kinematics["position"]
            orientation = kinematics["orientation"]
            velocity = kinematics["linear_velocity"]
        else:
            kinematics = raw[1]
            timestamp, landed_state = raw[3:5]
            position, orientation, velocity = kinematics[:3]

        return {
            "position_ned": _components(position, ("x_val", "y_val", "z_val")),
            "orientation_wxyz": _components(orientation, ("w_val", "x_val", "y_val", "z_val")),
            "velocity_ned": _components(velocity, ("x_val", "y_val", "z_val")),
            "timestamp_ns": timestamp,
            "landed_state": landed_state,
        }
    except (KeyError, IndexError, TypeError, ValueError) as error:
        raise ValueError("unsupported AirSim getMultirotorState response") from error