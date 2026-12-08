// ===========================
// 云资源调度、弹性策略、OSS 与一键编排类型定义
// ===========================
declare namespace API {
  interface CloudAccount {
    id: string;
    tenant_id: string;
    owner_user_id?: string;
    owner_username?: string;
    access_level?: 'admin' | 'owner' | 'bound' | string;
    bound_user_ids?: string[];
    name: string;
    provider: string;
    access_key_id?: string;
    region?: string;
    default_image_id?: string;
    default_instance_type?: string;
    default_security_group?: string;
    default_v_switch?: string;
    oss_bucket?: string;
    oss_endpoint?: string;
    status: string;
    created_at: string;
    updated_at: string;
  }

  interface CloudScalingPolicy {
    id: string;
    tenant_id: string;
    cloud_account_id: string;
    name: string;
    enabled: boolean;
    min_instances: number;
    max_instances: number;
    agent_workers?: number;
    scale_up_threshold: number;
    scale_down_threshold: number;
    cooldown_seconds: number;
    instance_ttl_minutes: number;
    spot_strategy: string;
    max_spot_price: number;
    spot_duration_hours?: number;
    user_data_template: string;
    last_scale_action?: string;
    created_at: string;
    updated_at: string;
  }

  interface CloudInstance {
    id: string;
    tenant_id: string;
    cloud_account_id: string;
    policy_id: string;
    provider_instance_id: string;
    agent_id: string;
    ip: string;
    region: string;
    status: string;
    spot: boolean;
    reboot_count: number;
    error_message?: string;
    launched_at?: string;
    ready_at?: string;
    terminated_at?: string;
    created_at: string;
    updated_at: string;
  }

  interface CloudDashboard {
    active_accounts: number;
    enabled_policies: number;
    running_instances: number;
    total_instances: number;
    recent_events: CloudInstance[];
  }

  interface CreateCloudAccountRequest {
    name: string;
    provider: string;
    access_key_id: string;
    access_key_secret: string;
    bound_user_ids?: string[];
    region?: string;
    default_image_id?: string;
    default_instance_type?: string;
    default_security_group?: string;
    default_v_switch?: string;
    oss_bucket?: string;
    oss_endpoint?: string;
  }

  interface CloudAccountBindingsResponse {
    cloud_account_id: string;
    owner_user_id: string;
    user_ids: string[];
    bindings: {
      id: number;
      tenant_id: string;
      cloud_account_id: string;
      user_id: string;
      access_type: string;
      created_at: string;
      updated_at: string;
    }[];
  }

  interface RegionInfo {
    region_id: string;
    local_name: string;
    endpoint: string;
  }

  interface ReleaseFileInfo {
    name: string;
    size: number;
    modified: string;
  }

  interface OSSFileInfo {
    key: string;
    size: number;
    last_modified: string;
  }

  interface CreateCloudInstanceRequest {
    account_id: string;
    count: number;
    instance_type?: string;
    region?: string;
  }

  interface CloudAccountPolicyDependency {
    id: string;
    name: string;
    enabled: boolean;
  }

  interface CloudAccountPolicyConflict {
    code: 'cloud_account_has_policies';
    cloud_account_id: string;
    policy_count: number;
    policies: CloudAccountPolicyDependency[];
    policies_truncated: boolean;
  }

  interface CloudRecommendationItem {
    region: string;
    region_name?: string;
    instance_type: string;
    cpu: number;
    memory_gb: number;
    family: string;
    status: string;
    instance_price: number;
    spot_price: number;
    total_hourly: number;
    currency: string;
    price_unit: string;
    price_source: 'spot' | 'postpaid' | string;
  }

  interface CloudRecommendationResult {
    recommendations: CloudRecommendationItem[];
    cheapest?: CloudRecommendationItem | null;
    warnings?: string[];
    regions_scanned: number;
    regions_succeeded: number;
    regions_failed: number;
    price_requests: number;
  }

  interface CloudOSSUploadResponse extends MessageResponse {
    uploaded?: string[];
    count?: number;
    bucket?: string;
  }

  interface CloudOSSTestResult extends MessageResponse {
    connection?: boolean;
    connection_err?: string;
    bucket?: string;
    endpoint?: string;
    file_count?: number;
    total_size?: number;
    agent_ready?: boolean;
    required_agent?: string;
    files?: OSSFileInfo[];
  }

  interface CloudResourceItem {
    id: string;
    name?: string;
    desc?: string;
  }

  interface CloudInstanceTypeOption {
    id?: string;
    instance_type?: string;
    region?: string;
    cpu: number;
    memory_gb: number;
    family?: string;
    status?: string;
    total_hourly?: number;
    currency?: string;
  }

  interface CloudRegionOption {
    region_id?: string;
    value?: string;
    local_name?: string;
    endpoint?: string;
  }

  interface CloudResourceDiscovery {
    region?: string;
    images?: CloudResourceItem[];
    security_groups?: CloudResourceItem[];
    v_switches?: CloudResourceItem[];
    instance_types?: CloudInstanceTypeOption[];
    recommendations?: CloudRecommendationItem[];
    cheapest?: CloudRecommendationItem | null;
    regions?: CloudRegionOption[];
    warnings?: string[];
    [key: string]: unknown;
  }

  interface CloudPriceQuote {
    instance_type: string;
    region: string;
    spot_strategy: string;
    instance_price: number;
    spot_price: number;
    spot_discount: number;
    total_hourly: number;
    currency: string;
    price_unit: string;
    status?: string;
    message?: string;
  }

  interface CloudOneClickSetupResult extends MessageResponse {
    policy_created?: boolean;
    warnings?: string[];
    current_config?: {
      region?: string;
      instance_type?: string;
      image_id?: string;
      security_group?: string;
      v_switch?: string;
      oss_bucket?: string;
      oss_endpoint?: string;
    };
    chosen?: {
      instance_type?: string;
      image_id?: string;
      image_name?: string;
      security_group?: string;
      v_switch?: string;
      oss_bucket?: string;
      oss_endpoint?: string;
    };
    discovery?: {
      instance_types?: number;
      images?: number;
      security_groups?: number;
      v_switches?: number;
    };
    steps?: Array<Record<string, unknown>>;
    policy_id?: string;
    [key: string]: unknown;
  }

  interface CloudPermissionPolicyItem {
    policy_name: string;
    policy_type: string;
    attach_source: string;
    description?: string;
    policy_document?: string;
  }

  interface CloudRequiredPermissionItem {
    action_pattern: string;
    category: string;
    description?: string;
    satisfied: boolean;
  }

  interface CloudPermissionCheckData {
    can_one_click_setup?: boolean;
    missing_permissions?: string[];
    identity_type?: string;
    user_name?: string;
    account_id?: string;
    identity_arn?: string;
    policies?: CloudPermissionPolicyItem[];
    required_permissions?: CloudRequiredPermissionItem[];
  }

  interface CloudPermissionCheckResult extends MessageResponse, CloudPermissionCheckData {
    data?: CloudPermissionCheckData;
    all_passed?: boolean;
    items?: Array<Record<string, unknown>>;
  }
}
