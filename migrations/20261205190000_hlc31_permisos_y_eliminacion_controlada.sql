-- HLC-31-S: permisos de miembros y eliminación con confirmación administrativa.
-- Esta migración se incorpora a la rama; no se ejecuta sobre Supabase desde aquí.

begin;

-- 1) Acceso a fichas: miembros aprobados y no bloqueados pueden consultar,
-- crear y editar. No existe política DELETE directa.
drop policy if exists "acceso_total_registros_hlc31" on public.registros_hlc31;
drop policy if exists "HLC31 miembros aprobados pueden consultar" on public.registros_hlc31;
drop policy if exists "HLC31 miembros aprobados pueden crear" on public.registros_hlc31;
drop policy if exists "HLC31 miembros aprobados pueden editar" on public.registros_hlc31;

create policy "HLC31 miembros aprobados pueden consultar"
on public.registros_hlc31 for select to authenticated
using (exists (
  select 1 from public.profiles p
  where p.id = auth.uid() and p.aprobado = true and p.bloqueado = false
));

create policy "HLC31 miembros aprobados pueden crear"
on public.registros_hlc31 for insert to authenticated
with check (exists (
  select 1 from public.profiles p
  where p.id = auth.uid() and p.aprobado = true and p.bloqueado = false
));

create policy "HLC31 miembros aprobados pueden editar"
on public.registros_hlc31 for update to authenticated
using (exists (
  select 1 from public.profiles p
  where p.id = auth.uid() and p.aprobado = true and p.bloqueado = false
))
with check (exists (
  select 1 from public.profiles p
  where p.id = auth.uid() and p.aprobado = true and p.bloqueado = false
));

-- RLS no reemplaza los privilegios SQL: retirar DELETE/TRUNCATE explícitamente.
-- Los miembros conservan únicamente lectura, alta y edición directa.
revoke all on table public.registros_hlc31 from anon, authenticated;
grant select, insert, update on table public.registros_hlc31 to authenticated;

-- 2) Storage compartido: se conserva el comportamiento de los adjuntos ajenos
-- a HLC-31-S. Los archivos hlc31/* solo los puede borrar Administración.
drop policy if exists "Actualizacion casos-adjuntos autenticados" on storage.objects;
drop policy if exists "Borrado casos-adjuntos autenticados" on storage.objects;
drop policy if exists "Lectura casos-adjuntos autenticados" on storage.objects;
drop policy if exists "Subida casos-adjuntos autenticados" on storage.objects;

create policy "casos-adjuntos miembros aprobados pueden leer"
on storage.objects for select to authenticated
using (
  bucket_id = 'casos-adjuntos'
  and exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.aprobado = true and p.bloqueado = false
  )
);

create policy "casos-adjuntos miembros aprobados pueden subir"
on storage.objects for insert to authenticated
with check (
  bucket_id = 'casos-adjuntos'
  and exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.aprobado = true and p.bloqueado = false
  )
);

create policy "casos-adjuntos miembros aprobados pueden actualizar"
on storage.objects for update to authenticated
using (
  bucket_id = 'casos-adjuntos'
  and exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.aprobado = true and p.bloqueado = false
  )
)
with check (
  bucket_id = 'casos-adjuntos'
  and exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.aprobado = true and p.bloqueado = false
  )
);

-- Los adjuntos que no pertenecen a HLC-31-S conservan el borrado previo.
create policy "casos-adjuntos conservar borrado de otros formularios"
on storage.objects for delete to authenticated
using (
  bucket_id = 'casos-adjuntos'
  and name not like 'hlc31/%'
);

create policy "HLC31 solo administracion puede borrar PDF"
on storage.objects for delete to authenticated
using (
  bucket_id = 'casos-adjuntos'
  and name like 'hlc31/%'
  and exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and p.es_admin = true
      and p.aprobado = true
      and p.bloqueado = false
  )
);

-- 3) Registro auditable de solicitudes de eliminación HLC-31-S.
create table if not exists public.registros_hlc31_solicitudes_eliminacion (
  id uuid primary key default gen_random_uuid(),
  registro_id uuid not null,
  nombre_medico text not null default '',
  nombre_original text,
  ruta_storage text,
  solicitante_id uuid not null,
  solicitante_nombre text not null default '',
  motivo text,
  estado text not null default 'pendiente'
    check (estado in ('pendiente', 'en_proceso', 'aprobada', 'rechazada')),
  created_at timestamptz not null default now(),
  resolved_at timestamptz,
  resolved_by uuid
);

create unique index if not exists registros_hlc31_una_solicitud_abierta_por_registro
on public.registros_hlc31_solicitudes_eliminacion (registro_id)
where estado in ('pendiente', 'en_proceso');

alter table public.registros_hlc31_solicitudes_eliminacion enable row level security;

drop policy if exists "HLC31 solicitudes visibles para solicitante y administracion"
on public.registros_hlc31_solicitudes_eliminacion;

create policy "HLC31 solicitudes visibles para solicitante y administracion"
on public.registros_hlc31_solicitudes_eliminacion for select to authenticated
using (
  exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and p.aprobado = true
      and p.bloqueado = false
      and (p.es_admin = true or p.id = solicitante_id)
  )
);

revoke all on public.registros_hlc31_solicitudes_eliminacion from public, anon, authenticated;
grant select on public.registros_hlc31_solicitudes_eliminacion to authenticated;

-- 4) Cualquier miembro aprobado puede proponer la eliminación de una ficha.
create or replace function public.solicitar_eliminacion_hlc31(
  p_registro_id uuid,
  p_motivo text default null
) returns uuid
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_registro public.registros_hlc31%rowtype;
  v_nombre text;
  v_solicitante_nombre text;
  v_ruta_storage text;
  v_solicitud_id uuid;
begin
  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.aprobado = true and p.bloqueado = false
  ) then
    raise exception 'No tenés permisos para solicitar esta eliminación.';
  end if;

  select * into v_registro
  from public.registros_hlc31
  where id = p_registro_id
  for update;

  if not found then
    raise exception 'No se encontró la ficha HLC-31-S.';
  end if;

  v_nombre := concat_ws(
    ' ',
    nullif(trim(coalesce(v_registro.datos ->> '900_10_Text_SanSerif', '')), ''),
    nullif(trim(coalesce(v_registro.datos ->> '900_11_Text_SanSerif', '')), '')
  );

  select concat_ws(' ', nullif(trim(coalesce(p.nombre, '')), ''),
                           nullif(trim(coalesce(p.apellido, '')), ''))
  into v_solicitante_nombre
  from public.profiles p
  where p.id = auth.uid();

  -- Recuperar la ruta convencional cuando el registro antiguo perdió
  -- ruta_storage, pero el PDF todavía existe en el bucket.
  v_ruta_storage := v_registro.ruta_storage;
  if v_ruta_storage is null then
    select o.name into v_ruta_storage
    from storage.objects o
    where o.bucket_id = 'casos-adjuntos'
      and o.name = 'hlc31/registro_' || v_registro.id::text || '.pdf';
  end if;

  insert into public.registros_hlc31_solicitudes_eliminacion
    (registro_id, nombre_medico, nombre_original, ruta_storage,
     solicitante_id, solicitante_nombre, motivo)
  values
    (v_registro.id, coalesce(v_nombre, ''), v_registro.nombre_original,
     v_ruta_storage, auth.uid(), coalesce(v_solicitante_nombre, ''),
     nullif(trim(coalesce(p_motivo, '')), ''))
  returning id into v_solicitud_id;

  return v_solicitud_id;
exception
  when unique_violation then
    raise exception 'Ya existe una solicitud pendiente para esta ficha.';
end;
$function$;

-- 5) Un administrador puede iniciar el borrado. Se separa la operación de
-- Storage de la transacción SQL para poder reintentar si falla la eliminación
-- del PDF, sin perder la ficha ni la solicitud.
create or replace function public.preparar_eliminacion_hlc31(
  p_solicitud_id uuid
) returns jsonb
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_solicitud public.registros_hlc31_solicitudes_eliminacion%rowtype;
begin
  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and p.es_admin = true
      and p.aprobado = true
      and p.bloqueado = false
  ) then
    raise exception 'Solo Administración puede confirmar esta eliminación.';
  end if;

  select * into v_solicitud
  from public.registros_hlc31_solicitudes_eliminacion
  where id = p_solicitud_id
  for update;

  if not found then
    raise exception 'No se encontró la solicitud.';
  end if;

  if v_solicitud.estado not in ('pendiente', 'en_proceso') then
    raise exception 'La solicitud ya fue resuelta.';
  end if;

  -- No iniciar la eliminación si la ficha conserva información vinculada.
  -- Así no se elimina primero el PDF para después fallar por una FK o perder
  -- conversaciones que tengan ON DELETE CASCADE.
  if exists (
    select 1
    from public.seguimiento_medicos sm
    where sm.hlc31_id = v_solicitud.registro_id
  ) or exists (
    select 1
    from public.seguimiento_conversaciones_medicos scm
    where scm.hlc31_id = v_solicitud.registro_id
  ) then
    raise exception
      'No se puede eliminar esta ficha porque tiene información de seguimiento o conversaciones vinculadas. Revisá esos datos antes de solicitar nuevamente la eliminación.';
  end if;

  update public.registros_hlc31_solicitudes_eliminacion
  set estado = 'en_proceso'
  where id = p_solicitud_id;

  return jsonb_build_object(
    'registro_id', v_solicitud.registro_id,
    'ruta_storage', v_solicitud.ruta_storage
  );
end;
$function$;

-- 6) Finaliza el borrado después de que Storage confirmó la eliminación del PDF.
create or replace function public.finalizar_eliminacion_hlc31(
  p_solicitud_id uuid
) returns void
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_solicitud public.registros_hlc31_solicitudes_eliminacion%rowtype;
begin
  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and p.es_admin = true
      and p.aprobado = true
      and p.bloqueado = false
  ) then
    raise exception 'Solo Administración puede finalizar esta eliminación.';
  end if;

  select * into v_solicitud
  from public.registros_hlc31_solicitudes_eliminacion
  where id = p_solicitud_id
  for update;

  if not found or v_solicitud.estado <> 'en_proceso' then
    raise exception 'La solicitud no está lista para finalizar.';
  end if;

  delete from public.registros_hlc31
  where id = v_solicitud.registro_id;

  update public.registros_hlc31_solicitudes_eliminacion
  set estado = 'aprobada',
      resolved_at = now(),
      resolved_by = auth.uid()
  where id = p_solicitud_id;
end;
$function$;

-- 7) Administración puede rechazar una solicitud que todavía no inició el borrado.
create or replace function public.rechazar_eliminacion_hlc31(
  p_solicitud_id uuid,
  p_motivo text default null
) returns void
language plpgsql
security definer
set search_path = ''
as $function$
begin
  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and p.es_admin = true
      and p.aprobado = true
      and p.bloqueado = false
  ) then
    raise exception 'Solo Administración puede rechazar esta solicitud.';
  end if;

  update public.registros_hlc31_solicitudes_eliminacion
  set estado = 'rechazada',
      motivo = coalesce(nullif(trim(coalesce(p_motivo, '')), ''), motivo),
      resolved_at = now(),
      resolved_by = auth.uid()
  where id = p_solicitud_id and estado = 'pendiente';

  if not found then
    raise exception 'La solicitud ya fue resuelta o el borrado ya está en proceso.';
  end if;
end;
$function$;

revoke all on function public.solicitar_eliminacion_hlc31(uuid, text) from public, anon;
revoke all on function public.preparar_eliminacion_hlc31(uuid) from public, anon;
revoke all on function public.finalizar_eliminacion_hlc31(uuid) from public, anon;
revoke all on function public.rechazar_eliminacion_hlc31(uuid, text) from public, anon;

grant execute on function public.solicitar_eliminacion_hlc31(uuid, text) to authenticated;
grant execute on function public.preparar_eliminacion_hlc31(uuid) to authenticated;
grant execute on function public.finalizar_eliminacion_hlc31(uuid) to authenticated;
grant execute on function public.rechazar_eliminacion_hlc31(uuid, text) to authenticated;

commit;
